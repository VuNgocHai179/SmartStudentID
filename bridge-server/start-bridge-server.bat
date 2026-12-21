@echo off
chcp 65001 >nul
cd /d "%~dp0\.."
echo Stopping any old BridgeServer instance on port 8080...
for /f "tokens=5" %%a in ('netstat -aon ^| findstr ":8080" ^| findstr "LISTENING"') do taskkill /F /PID %%a >nul 2>&1

echo Setting up USB reverse forwarding (adb reverse tcp:8443 tcp:8443)...
if exist "E:\AndroidSDK\platform-tools\adb.exe" (
    "E:\AndroidSDK\platform-tools\adb.exe" reverse tcp:8443 tcp:8443 >nul 2>&1
) else (
    adb reverse tcp:8443 tcp:8443 >nul 2>&1
)

rem The phone needs this port when it connects over Wi-Fi or Tailscale (100.64.0.0/10); over USB it does not
netsh advfirewall firewall show rule name="SmartStudent Bridge 8443" >nul 2>&1
if errorlevel 1 (
    echo [WARN] No firewall rule for port 8443, so phones on the Wi-Fi or Tailscale may not reach this PC. Run once as administrator:
    echo   netsh advfirewall firewall add rule name="SmartStudent Bridge 8443" dir=in action=allow protocol=TCP localport=8443 remoteip=localsubnet,100.64.0.0/10
)

echo Compiling and starting Smart Student ID PC Bridge & SQLite Database Server...
javac -encoding UTF-8 --add-modules java.smartcardio,jdk.httpserver,java.sql -cp "bridge-server\lib\*" bridge-server\src\*.java -d bridge-server\out
if errorlevel 1 (
    echo [ERROR] BridgeServer compilation failed. Fix the errors above before starting the server.
    pause
    exit /b 1
)
java -Dfile.encoding=UTF-8 --add-modules java.smartcardio,jdk.httpserver,java.sql -cp "bridge-server\out;bridge-server\web;bridge-server\lib\*" BridgeServer
pause
