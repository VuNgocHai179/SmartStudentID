@echo off
rem Runs the security suite with Gradle + JUnit 5 and opens the HTML report (one row per case, PASS green, FAIL red).
rem Gradle's own report is at bridge-server\build\reports\tests\test\index.html.
setlocal
cd /d "%~dp0\.."
call gradlew.bat -p bridge-server test --console=plain
set "RESULT=%ERRORLEVEL%"
start "" "%~dp0build\reports\security\index.html"
exit /b %RESULT%
