@echo off
rem Cua so dich Debug Shell cua JCIDE. Can JDK 22 tro len.
setlocal
cd /d "%~dp0"
set "OUT=%TEMP%\smartstudent-jcide-viewer"
javac -encoding UTF-8 --add-modules java.smartcardio,jdk.httpserver,java.sql -cp "lib\*" -sourcepath src -d "%OUT%" jcide-viewer\*.java
if errorlevel 1 (
    echo [ERROR] Khong bien dich duoc, xem loi o tren. Tool can JDK 22 tro len.
    pause
    exit /b 1
)
start "" javaw --enable-native-access=ALL-UNNAMED -cp "%OUT%" JcideDebugViewer
