@echo off
rem Runs the security acceptance suite (bridge-server/test/SecurityAcceptanceTest.java) on a fresh database in a
rem temporary folder and writes the result table to docs/testcase/ket-qua-kiem-thu-bao-mat.md.
setlocal
rem UTF-8 console so the Vietnamese case names print correctly during the demo
chcp 65001 >nul
cd /d "%~dp0\.."
set "ROOT=%CD%"
set "WORK=%TEMP%\smartstudent-security-tests-%RANDOM%%RANDOM%"
mkdir "%WORK%\out" || exit /b 1
javac -encoding UTF-8 --add-modules java.smartcardio,jdk.httpserver,java.sql -cp "bridge-server\lib\*" -d "%WORK%\out" bridge-server\src\*.java bridge-server\test\*.java bridge-server\jcide-viewer\DebugShellLog.java
if errorlevel 1 (
    rmdir /s /q "%WORK%"
    exit /b 1
)
cd /d "%WORK%"
java -Dfile.encoding=UTF-8 -Dstdout.encoding=UTF-8 --add-modules java.smartcardio,jdk.httpserver,java.sql -cp "%WORK%\out;%ROOT%\bridge-server\web;%ROOT%\bridge-server\lib\*" SecurityAcceptanceTest "%ROOT%\docs\testcase\ket-qua-kiem-thu-bao-mat.md"
set "RESULT=%ERRORLEVEL%"
cd /d "%ROOT%"
rmdir /s /q "%WORK%"
exit /b %RESULT%
