package com.example.smartstudentid.ui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Outline;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.text.Layout;
import android.text.StaticLayout;
import android.text.TextPaint;
import android.text.TextUtils;
import android.util.AttributeSet;
import android.view.View;
import android.view.ViewOutlineProvider;

import androidx.annotation.DrawableRes;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;

import com.example.smartstudentid.R;
import com.example.smartstudentid.model.BookInfo;

/** A book cover: the art of the title with the title and author printed on it. Everything scales with the view. */
public class BookCoverView extends View {

    /** Height of a cover for a width of 1, the shape of the cover art. */
    public static final float RATIO = 168f / 120f;

    private final TextPaint titlePaint = new TextPaint(Paint.ANTI_ALIAS_FLAG);
    private final TextPaint authorPaint = new TextPaint(Paint.ANTI_ALIAS_FLAG);
    private final Paint spinePaint = new Paint();
    private String title = "";
    private String author = "";
    @Nullable private Drawable art;
    @Nullable private StaticLayout titleLayout;
    private CharSequence authorLine = "";

    public BookCoverView(Context context) {
        this(context, null);
    }

    public BookCoverView(Context context, @Nullable AttributeSet attrs) {
        super(context, attrs);
        titlePaint.setColor(Color.WHITE);
        titlePaint.setTypeface(Typeface.create("sans-serif-condensed", Typeface.BOLD));
        authorPaint.setColor(0xE6FFFFFF);
        authorPaint.setTypeface(Typeface.create("sans-serif-condensed", Typeface.NORMAL));
        setOutlineProvider(new ViewOutlineProvider() {
            @Override
            public void getOutline(View view, Outline outline) {
                outline.setRoundRect(0, 0, view.getWidth(), view.getHeight(), view.getWidth() * 0.05f);
            }
        });
        setClipToOutline(true);
    }

    public void setBook(@Nullable String bookTitle, @Nullable String bookAuthor) {
        String newTitle = bookTitle == null ? "" : bookTitle;
        String newAuthor = bookAuthor == null ? "" : bookAuthor;
        if (art != null && newTitle.equals(title) && newAuthor.equals(author)) return;
        title = newTitle;
        author = newAuthor;
        art = ContextCompat.getDrawable(getContext(), artOf(BookInfo.of(title)));
        setContentDescription("Bìa sách " + title);
        layoutText();
        invalidate();
    }

    @DrawableRes
    private static int artOf(BookInfo info) {
        switch (info) {
            case JAVA_CARD: return R.drawable.cover_java_card;
            case MOBILE_SECURITY: return R.drawable.cover_mobile_security;
            case PERFORMANCE: return R.drawable.cover_performance;
            case CRYPTOGRAPHY: return R.drawable.cover_cryptography;
            case NETWORK_SECURITY: return R.drawable.cover_network_security;
            case CARD_HANDBOOK: return R.drawable.cover_card_handbook;
            default: return R.drawable.cover_generic;
        }
    }

    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        int width = MeasureSpec.getSize(widthMeasureSpec);
        setMeasuredDimension(width, Math.round(width * RATIO));
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        layoutText();
    }

    private void layoutText() {
        int textWidth = Math.round(getWidth() * 0.8f);
        if (textWidth <= 0) return;
        titlePaint.setTextSize(getWidth() * 0.115f);
        authorPaint.setTextSize(getWidth() * 0.08f);
        titleLayout = StaticLayout.Builder.obtain(title, 0, title.length(), titlePaint, textWidth)
                .setAlignment(Layout.Alignment.ALIGN_NORMAL)
                .setIncludePad(false)
                .setMaxLines(4)
                .setEllipsize(TextUtils.TruncateAt.END)
                .build();
        authorLine = TextUtils.ellipsize(author, authorPaint, textWidth, TextUtils.TruncateAt.END);
    }

    @Override
    protected void onDraw(@NonNull Canvas canvas) {
        if (art == null) return;
        float w = getWidth();
        float h = getHeight();
        art.setBounds(0, 0, getWidth(), getHeight());
        art.draw(canvas);
        // The fold beside the spine
        spinePaint.setColor(0x33000000);
        canvas.drawRect(0, 0, w * 0.045f, h, spinePaint);
        spinePaint.setColor(0x40FFFFFF);
        canvas.drawRect(w * 0.045f, 0, w * 0.057f, h, spinePaint);
        if (titleLayout != null) {
            canvas.save();
            canvas.translate(w * 0.12f, h * 0.06f);
            titleLayout.draw(canvas);
            canvas.restore();
        }
        canvas.drawText(authorLine, 0, authorLine.length(), w * 0.12f, h * 0.955f, authorPaint);
    }
}
