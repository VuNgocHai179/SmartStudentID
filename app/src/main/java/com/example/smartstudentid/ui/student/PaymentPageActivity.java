package com.example.smartstudentid.ui.student;

import android.annotation.SuppressLint;
import android.content.ContentValues;
import android.content.Intent;
import android.net.Uri;
import android.net.http.SslCertificate;
import android.net.http.SslError;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;
import android.view.View;
import android.webkit.SslErrorHandler;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.Nullable;
import androidx.core.content.FileProvider;

import com.example.smartstudentid.R;
import com.example.smartstudentid.apdu.BridgeTrust;
import com.example.smartstudentid.security.BaseSecureActivity;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;

/**
 * Shows the bridge's payment page. A browser would only warn that it does not know the certificate; this screen checks
 * that it is the bridge's own, so the account number on the page cannot be swapped on the way.
 */
public class PaymentPageActivity extends BaseSecureActivity {

    public static final String EXTRA_URL = "extra_url";
    private static final String PNG_DATA_URL = "data:image/png;base64,";

    private WebView web;
    private View errorPanel;
    private TextView tvError;
    private String pageUrl;
    private boolean failed;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_payment_page);
        applySafeAreaPadding(findViewById(R.id.paymentPageRoot), true, true);
        web = findViewById(R.id.webPaymentPage);
        errorPanel = findViewById(R.id.llPaymentPageError);
        tvError = findViewById(R.id.tvPaymentPageError);
        pageUrl = getIntent().getStringExtra(EXTRA_URL);
        if (pageUrl == null) {
            finish();
            return;
        }
        findViewById(R.id.btnPaymentPageClose).setOnClickListener(v -> finish());
        findViewById(R.id.btnPaymentPageRetry).setOnClickListener(v -> load());

        // The page needs no script, and nothing from this phone
        web.getSettings().setAllowFileAccess(false);
        web.getSettings().setAllowContentAccess(false);
        web.setWebViewClient(new BridgePageClient());
        web.setOnLongClickListener(v -> {
            WebView.HitTestResult hit = web.getHitTestResult();
            String src = hit.getType() == WebView.HitTestResult.IMAGE_TYPE ? hit.getExtra() : null;
            if (src == null || !src.startsWith(PNG_DATA_URL)) return false;
            saveQr(Base64.decode(src.substring(PNG_DATA_URL.length()), Base64.DEFAULT));
            return true;
        });
        load();
    }

    private void load() {
        failed = false;
        errorPanel.setVisibility(View.GONE);
        web.loadUrl(pageUrl);
    }

    private void showError(String message) {
        failed = true;
        web.setVisibility(View.INVISIBLE);
        tvError.setText(message);
        errorPanel.setVisibility(View.VISIBLE);
    }

    /** The banking app on the same phone reads the code from a picture. Release builds also block screenshots. */
    private void saveQr(byte[] png) {
        String name = "vietqr-" + System.currentTimeMillis() + ".png";
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ContentValues values = new ContentValues();
                values.put(MediaStore.Images.Media.DISPLAY_NAME, name);
                values.put(MediaStore.Images.Media.MIME_TYPE, "image/png");
                values.put(MediaStore.Images.Media.RELATIVE_PATH, Environment.DIRECTORY_PICTURES);
                Uri uri = getContentResolver().insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values);
                if (uri == null) throw new IOException("no gallery entry");
                write(getContentResolver().openOutputStream(uri), png);
                Toast.makeText(this, "Đã lưu mã QR vào thư viện ảnh.", Toast.LENGTH_SHORT).show();
                return;
            }
            // Older versions need a storage permission for the gallery, so another app gets the picture instead
            File file = new File(getCacheDir(), "vietqr.png");
            write(new FileOutputStream(file), png);
            Intent send = new Intent(Intent.ACTION_SEND).setType("image/png")
                    .putExtra(Intent.EXTRA_STREAM, FileProvider.getUriForFile(this, getPackageName() + ".fileprovider", file))
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(send, "Lưu mã QR"));
        } catch (Exception e) {
            Toast.makeText(this, "Không lưu được mã QR.", Toast.LENGTH_SHORT).show();
        }
    }

    private static void write(OutputStream out, byte[] data) throws IOException {
        if (out == null) throw new IOException("no output");
        try (OutputStream o = out) {
            o.write(data);
        }
    }

    @Override
    protected void onDestroy() {
        if (web != null) web.destroy();
        super.onDestroy();
    }

    private final class BridgePageClient extends WebViewClient {

        /** The system never knows the bridge's certificate, so every page load asks here. */
        @SuppressLint("WebViewClientOnReceivedSslError")
        @Override
        public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
            byte[] der = SslCertificate.saveState(error.getCertificate()).getByteArray("x509-certificate");
            if (BridgeTrust.isBridgeCertificate(der)) {
                handler.proceed();
                return;
            }
            handler.cancel();
            showError("Máy chủ này không phải máy chủ của Học viện nên trang chuyển khoản đã bị chặn. Đừng chuyển tiền.");
        }

        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            Uri page = Uri.parse(pageUrl);
            Uri next = request.getUrl();
            return !"https".equals(next.getScheme()) || !String.valueOf(page.getAuthority()).equals(next.getAuthority());
        }

        @Override
        public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
            if (request.isForMainFrame() && !failed) {
                showError("Mất kết nối tới máy chủ. Nếu bạn đã chuyển tiền, tiền vẫn được ghi nhận.");
            }
        }

        @Override
        public void onPageFinished(WebView view, String url) {
            if (!failed) web.setVisibility(View.VISIBLE);
        }
    }
}
