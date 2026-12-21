@echo off
setlocal
cd /d "%~dp0\.."
set "ROOT=%CD%"
set "WORK=%TEMP%\smartstudent-bridge-tests-%RANDOM%%RANDOM%"
mkdir "%WORK%\out" || exit /b 1
javac -encoding UTF-8 --add-modules java.smartcardio,jdk.httpserver,java.sql -cp "bridge-server\lib\*" -d "%WORK%\out" bridge-server\src\*.java bridge-server\test\*.java bridge-server\jcide-viewer\DebugShellLog.java
if errorlevel 1 (
    rmdir /s /q "%WORK%"
    exit /b 1
)
cd /d "%WORK%"
java -Dfile.encoding=UTF-8 --add-modules java.smartcardio,jdk.httpserver,java.sql -cp "%WORK%\out;%ROOT%\bridge-server\web;%ROOT%\bridge-server\lib\*" BridgeRegressionTest
set "RESULT=%ERRORLEVEL%"
cd /d "%ROOT%"
rmdir /s /q "%WORK%"
exit /b %RESULT%
