# Kiểm thử applet trên jCardSim

`AppletRun.java` gửi lệnh APDU tới hai applet biên dịch từ mã nguồn trong `../smartstudent/smartstudent/src`: 51 ca cho `SmartCampusApplet`, 22 ca cho `BankWalletApplet`. Cần JDK trong PATH, không cần JCIDE hay thẻ thật.

Chạy `run-applet-tests.bat`. Dòng cuối phải là `TOTAL 73 pass=73 fail=0`; có ca lỗi thì mã thoát là 1.

`lib/jcardsim-3.0.5.11.jar` là bản `com.klinec:jcardsim:3.0.5.11`, giấy phép Apache 2.0. Kết quả trên jCardSim không thay cho kết quả trên JCIDE hoặc thẻ thật.
