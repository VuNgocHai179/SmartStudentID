import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GraphicsEnvironment;
import java.awt.Rectangle;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.util.ArrayList;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableCellRenderer;

/** Small window that stays above JCIDE and shows in words what the Debug Shell shows in hex. */
public final class JcideDebugViewer {

    private static final int POLL_MS = 400;
    private static final int HEX_COLUMN = 2;
    private static final int REQUEST_COLUMN = 3;
    private static final int RESULT_COLUMN = 4;
    private static final Color OK = new Color(0x04, 0x78, 0x57);
    private static final Color WARNING = new Color(0xB4, 0x53, 0x09);
    private static final Color FAILED = new Color(0xB9, 0x1C, 0x1C);
    private static final Color MUTED = new Color(0x64, 0x74, 0x8B);

    private final DefaultTableModel model = new DefaultTableModel(
            new Object[]{"Mã lệnh", "Applet", "Mã hex", "Yêu cầu gửi tới thẻ", "Thẻ trả lời"}, 0) {
        @Override
        public boolean isCellEditable(int row, int column) {
            return false;
        }
    };
    private final JTable table = new JTable(model);
    private final JLabel status = new JLabel("Đang tìm JCIDE...");
    private final JCheckBox projectOnly = new JCheckBox("Chỉ lệnh của đồ án", true);
    private final List<Integer> statusWords = new ArrayList<>();
    private List<DebugShellLog.Exchange> exchanges = new ArrayList<>();
    private String shownText;
    private int hidden;
    private int fontSize = 14;

    public static void main(String[] args) throws Exception {
        UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        SwingUtilities.invokeLater(() -> new JcideDebugViewer().open());
    }

    private void open() {
        JFrame frame = new JFrame("Bản dịch Debug Shell (JCIDE)");
        JCheckBox onTop = new JCheckBox("Luôn nổi", true);
        onTop.addActionListener(e -> frame.setAlwaysOnTop(onTop.isSelected()));
        projectOnly.addActionListener(e -> render());
        JButton clear = new JButton("Xóa màn hình");
        clear.addActionListener(e -> {
            hidden = exchanges.size();
            render();
        });
        JButton smaller = new JButton("A−");
        smaller.addActionListener(e -> resizeText(-1));
        JButton larger = new JButton("A+");
        larger.addActionListener(e -> resizeText(1));

        JPanel tools = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        for (Component c : new Component[]{projectOnly, onTop, smaller, larger, clear}) tools.add(c);
        status.setBorder(BorderFactory.createEmptyBorder(4, 10, 6, 10));

        table.setFillsViewportHeight(true);
        table.setGridColor(new Color(0xE2, 0xE8, 0xF0));
        table.setRowSelectionAllowed(false);
        table.setFocusable(false);
        table.getTableHeader().setReorderingAllowed(false);
        int[] widths = {140, 70, 300, 300, 320};
        for (int i = 0; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.setDefaultRenderer(Object.class, new WrappingCell());
        table.addComponentListener(new ComponentAdapter() {
            @Override
            public void componentResized(ComponentEvent e) {
                fitRows();
            }
        });

        frame.add(tools, BorderLayout.NORTH);
        frame.add(new JScrollPane(table), BorderLayout.CENTER);
        frame.add(status, BorderLayout.SOUTH);
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setMinimumSize(new Dimension(560, 260));
        // Bottom left: JCIDE has its Debug Shell on the right.
        Rectangle screen = GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
        frame.setSize(screen.width * 64 / 100, screen.height * 46 / 100);
        frame.setLocation(screen.x + 8, screen.y + screen.height - frame.getHeight() - 8);
        frame.setAlwaysOnTop(true);
        // JCIDE keeps the keyboard when this window opens.
        frame.setAutoRequestFocus(false);
        frame.setVisible(true);

        Thread reader = new Thread(this::pollShell, "debug-shell-reader");
        reader.setDaemon(true);
        reader.start();
    }

    private void pollShell() {
        DebugShellWindow shell = new DebugShellWindow();
        while (true) {
            try {
                String text = shell.read();
                if (text == null || !text.equals(shownText)) {
                    List<DebugShellLog.Exchange> parsed = text == null ? null : DebugShellLog.parse(text);
                    SwingUtilities.invokeAndWait(() -> show(parsed));
                }
                shownText = text;
                Thread.sleep(POLL_MS);
            } catch (InterruptedException e) {
                return;
            } catch (Exception e) {
                String message = "Lỗi khi đọc JCIDE: " + e;
                SwingUtilities.invokeLater(() -> status.setText(message));
                return;
            }
        }
    }

    private void show(List<DebugShellLog.Exchange> parsed) {
        if (parsed == null) {
            status.setText("Chưa thấy Debug Shell. Hãy mở JCIDE và bấm Run.");
            return;
        }
        // A shorter log means JCIDE started over.
        if (parsed.size() < exchanges.size()) hidden = 0;
        exchanges = parsed;
        render();
    }

    private void render() {
        model.setRowCount(0);
        statusWords.clear();
        DebugShellLog.Exchange previous = null;
        int repeated = 1;
        for (DebugShellLog.Exchange e : exchanges.subList(Math.min(hidden, exchanges.size()), exchanges.size())) {
            if (projectOnly.isSelected() && !e.isFromProject()) continue;
            // A photo is sent in dozens of chunks: keep one row for them.
            if (previous != null && e.isAvatarChunk() && e.command[1] == previous.command[1] && e.sw == previous.sw) {
                repeated++;
                model.setValueAt(e.code() + "  (×" + repeated + ")", model.getRowCount() - 1, 0);
                model.setValueAt(e.hex(), model.getRowCount() - 1, HEX_COLUMN);
                model.setValueAt(e.request(), model.getRowCount() - 1, REQUEST_COLUMN);
                model.setValueAt(e.result(), model.getRowCount() - 1, RESULT_COLUMN);
            } else {
                repeated = 1;
                model.addRow(new Object[]{e.code(), e.applet, e.hex(), e.request(), e.result()});
                statusWords.add(e.sw);
            }
            previous = e;
        }
        status.setText("Đang đọc Debug Shell của JCIDE • " + model.getRowCount() + " dòng");
        fitRows();
        SwingUtilities.invokeLater(() ->
                table.scrollRectToVisible(table.getCellRect(table.getRowCount() - 1, 0, true)));
    }

    private void resizeText(int step) {
        fontSize = Math.max(11, Math.min(26, fontSize + step));
        fitRows();
        table.repaint();
    }

    private void fitRows() {
        for (int row = 0; row < table.getRowCount(); row++) {
            int height = 0;
            for (int column = 0; column < table.getColumnCount(); column++) {
                height = Math.max(height,
                        table.prepareRenderer(table.getCellRenderer(row, column), row, column).getPreferredSize().height);
            }
            if (table.getRowHeight(row) != height) table.setRowHeight(row, height);
        }
    }

    private final class WrappingCell extends JTextArea implements TableCellRenderer {

        WrappingCell() {
            setLineWrap(true);
            setWrapStyleWord(true);
            setBorder(BorderFactory.createEmptyBorder(5, 7, 5, 7));
        }

        @Override
        public Component getTableCellRendererComponent(JTable t, Object value, boolean selected, boolean focused,
                                                       int row, int column) {
            setText(String.valueOf(value));
            boolean result = column == RESULT_COLUMN;
            boolean code = column == 0 || column == HEX_COLUMN;
            setFont(new Font(code ? "Consolas" : "Segoe UI", result ? Font.BOLD : Font.PLAIN,
                    code ? fontSize - 1 : fontSize));
            setForeground(result ? colorOf(statusWords.get(row)) : column < REQUEST_COLUMN ? MUTED : Color.BLACK);
            setSize(t.getColumnModel().getColumn(column).getWidth(), Short.MAX_VALUE);
            return this;
        }

        private Color colorOf(int sw) {
            if (sw < 0) return MUTED;
            if (sw == 0x9000) return OK;
            return (sw & 0xFFF0) == 0x63C0 ? WARNING : FAILED;
        }
    }
}
