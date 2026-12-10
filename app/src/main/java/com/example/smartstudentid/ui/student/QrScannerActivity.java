package com.example.smartstudentid.ui.student;

import android.Manifest;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.camera.core.Camera;
import androidx.camera.core.CameraSelector;
import androidx.camera.core.ImageAnalysis;
import androidx.camera.core.ImageProxy;
import androidx.camera.core.Preview;
import androidx.camera.lifecycle.ProcessCameraProvider;
import androidx.camera.view.PreviewView;
import androidx.core.content.ContextCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsControllerCompat;

import com.example.smartstudentid.R;
import com.example.smartstudentid.security.BaseSecureActivity;
import com.example.smartstudentid.wallet.MerchantPaymentQr;
import com.google.android.material.button.MaterialButton;
import com.google.common.util.concurrent.ListenableFuture;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;

import java.nio.ByteBuffer;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Full-screen CameraX QR code scanner for scanning the lecturer's rotating attendance QR.
 * Decodes YUV frames locally with ZXing Core without external camera apps or network calls.
 */
public class QrScannerActivity extends BaseSecureActivity {

    public static final String EXTRA_QR_CONTENT = "extra_qr_content";
    public static final String EXTRA_FALLBACK_OTP = "extra_fallback_otp";
    public static final String EXTRA_SCAN_MODE = "extra_scan_mode";
    public static final String MODE_ATTENDANCE = "ATTENDANCE";
    public static final String MODE_IDENTITY = "IDENTITY";
    /** Campus payment QR shown by a merchant (SSPAY|...); the caller checks its fields. */
    public static final String MODE_PAYMENT = "PAYMENT";

    private PreviewView previewViewQr;
    private TextView tvScannerHint;
    private MaterialButton btnScannerTorch;
    private String scanMode = MODE_ATTENDANCE;

    private ExecutorService cameraExecutor;
    private Camera activeCamera;
    private boolean torchEnabled = false;
    private final AtomicBoolean delivered = new AtomicBoolean(false);
    private final QRCodeReader qrReader = new QRCodeReader();
    private final Map<DecodeHintType, Object> decodeHints = new EnumMap<>(DecodeHintType.class);

    private ActivityResultLauncher<String> requestCameraPermissionLauncher;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_qr_scanner);

        WindowInsetsControllerCompat insetsController =
                WindowCompat.getInsetsController(getWindow(), getWindow().getDecorView());
        insetsController.setAppearanceLightStatusBars(false);
        insetsController.setAppearanceLightNavigationBars(false);

        applySafeAreaPadding(findViewById(R.id.scannerTopBar), true, false);
        applySafeAreaPadding(findViewById(R.id.scannerBottomBar), false, true);

        previewViewQr = findViewById(R.id.previewViewQr);
        tvScannerHint = findViewById(R.id.tvScannerHint);
        btnScannerTorch = findViewById(R.id.btnScannerTorch);
        TextView tvScannerTitle = findViewById(R.id.tvScannerTitle);
        String requestedMode = getIntent() != null ? getIntent().getStringExtra(EXTRA_SCAN_MODE) : null;
        if (MODE_IDENTITY.equals(requestedMode)) {
            scanMode = MODE_IDENTITY;
            if (tvScannerTitle != null) tvScannerTitle.setText("Quét QR Thẻ Sinh Viên");
            tvScannerHint.setText("Hướng camera vào mã QR định danh trên thẻ sinh viên");
        } else if (MODE_PAYMENT.equals(requestedMode)) {
            scanMode = MODE_PAYMENT;
            if (tvScannerTitle != null) tvScannerTitle.setText("Quét QR Thanh Toán");
            tvScannerHint.setText("Hướng camera vào mã QR thanh toán tại quầy dịch vụ");
        }

        decodeHints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
        cameraExecutor = Executors.newSingleThreadExecutor();

        requestCameraPermissionLauncher = registerForActivityResult(
                new ActivityResultContracts.RequestPermission(),
                granted -> {
                    if (Boolean.TRUE.equals(granted)) {
                        startCamera();
                    } else {
                        tvScannerHint.setText(!MODE_ATTENDANCE.equals(scanMode)
                                ? "Chưa cấp quyền Camera. Vui lòng cấp quyền để quét mã QR."
                                : "Chưa cấp quyền Camera. Hãy cấp quyền hoặc bấm nhập mã 6 số dự phòng bên dưới.");
                    }
                }
        );

        findViewById(R.id.btnScannerBack).setOnClickListener(v -> {
            setResult(RESULT_CANCELED);
            finish();
        });

        btnScannerTorch.setOnClickListener(v -> toggleTorch());

        android.view.View scannerBottomBar = findViewById(R.id.scannerBottomBar);
        android.view.View btnOtp = findViewById(R.id.btnScannerUseOtp);
        if (!MODE_ATTENDANCE.equals(scanMode)) {
            // The 6-digit fallback code exists only for attendance
            if (scannerBottomBar != null) scannerBottomBar.setVisibility(android.view.View.GONE);
            if (btnOtp != null) btnOtp.setVisibility(android.view.View.GONE);
        } else {
            btnOtp.setOnClickListener(v -> {
                if (delivered.compareAndSet(false, true)) {
                    Intent data = new Intent();
                    data.putExtra(EXTRA_FALLBACK_OTP, true);
                    setResult(RESULT_OK, data);
                    finish();
                }
            });
        }

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            startCamera();
        } else {
            requestCameraPermissionLauncher.launch(Manifest.permission.CAMERA);
        }
    }

    private void toggleTorch() {
        if (activeCamera == null || !activeCamera.getCameraInfo().hasFlashUnit()) {
            return;
        }
        torchEnabled = !torchEnabled;
        activeCamera.getCameraControl().enableTorch(torchEnabled);
        btnScannerTorch.setBackgroundTintList(android.content.res.ColorStateList.valueOf(
                torchEnabled ? 0xFF2563EB : 0x33FFFFFF));
    }

    private void startCamera() {
        ListenableFuture<ProcessCameraProvider> cameraProviderFuture = ProcessCameraProvider.getInstance(this);
        cameraProviderFuture.addListener(() -> {
            try {
                ProcessCameraProvider cameraProvider = cameraProviderFuture.get();
                Preview preview = new Preview.Builder().build();
                preview.setSurfaceProvider(previewViewQr.getSurfaceProvider());

                ImageAnalysis imageAnalysis = new ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build();
                imageAnalysis.setAnalyzer(cameraExecutor, this::analyzeImageFrame);

                cameraProvider.unbindAll();
                activeCamera = cameraProvider.bindToLifecycle(
                        this,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        imageAnalysis
                );
            } catch (Exception e) {
                tvScannerHint.setText(!MODE_ATTENDANCE.equals(scanMode)
                        ? "Không khởi động được camera."
                        : "Không khởi động được camera. Vui lòng dùng mã 6 số dự phòng.");
            }
        }, ContextCompat.getMainExecutor(this));
    }

    private String expectedPrefix() {
        if (MODE_IDENTITY.equals(scanMode)) return "SSID2|";
        if (MODE_PAYMENT.equals(scanMode)) return MerchantPaymentQr.PREFIX;
        return "ATT|";
    }

    private void analyzeImageFrame(@NonNull ImageProxy image) {
        if (delivered.get()) {
            image.close();
            return;
        }
        try {
            ImageProxy.PlaneProxy yPlane = image.getPlanes()[0];
            ByteBuffer yBuf = yPlane.getBuffer();
            int width = image.getWidth();
            int height = image.getHeight();
            int rowStride = yPlane.getRowStride();
            int pixelStride = yPlane.getPixelStride();

            byte[] yData = new byte[width * height];
            if (pixelStride == 1 && rowStride == width) {
                yBuf.get(yData, 0, yData.length);
            } else {
                byte[] rowBuf = new byte[rowStride];
                for (int row = 0; row < height; row++) {
                    yBuf.position(row * rowStride);
                    int remaining = Math.min(rowStride, yBuf.remaining());
                    yBuf.get(rowBuf, 0, remaining);
                    int dstOffset = row * width;
                    if (pixelStride == 1) {
                        System.arraycopy(rowBuf, 0, yData, dstOffset, width);
                    } else {
                        for (int col = 0; col < width; col++) {
                            yData[dstOffset + col] = rowBuf[col * pixelStride];
                        }
                    }
                }
            }

            PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(
                    yData, width, height, 0, 0, width, height, false);
            BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));
            Result result = qrReader.decode(bitmap, decodeHints);
            if (result != null && result.getText() != null) {
                String text = result.getText().trim();
                boolean expectedMatch = text.startsWith(expectedPrefix());
                if (expectedMatch) {
                    if (delivered.compareAndSet(false, true)) {
                        runOnUiThread(() -> {
                            Intent data = new Intent();
                            data.putExtra(EXTRA_QR_CONTENT, text);
                            setResult(RESULT_OK, data);
                            finish();
                        });
                    }
                } else {
                    String mismatchMsg = MODE_IDENTITY.equals(scanMode)
                            ? "Mã QR không phải thẻ định danh sinh viên (SSID2)"
                            : MODE_PAYMENT.equals(scanMode)
                            ? "Mã QR không phải mã thanh toán của Học viện"
                            : "Mã QR không thuộc hệ thống điểm danh lớp học";
                    runOnUiThread(() -> tvScannerHint.setText(mismatchMsg));
                }
            }
        } catch (ReaderException ignored) {
            // Frame did not contain a decodable QR code
        } catch (Exception ignored) {
        } finally {
            qrReader.reset();
            image.close();
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (cameraExecutor != null) {
            cameraExecutor.shutdownNow();
        }
    }
}
