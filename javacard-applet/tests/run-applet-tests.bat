@echo off
rem Runs the two applets on the jCardSim simulator: 51 cases of SmartCampusApplet, 22 of BankWalletApplet
setlocal
cd /d "%~dp0"
set "SRC=%CD%\..\smartstudent\smartstudent\src"
set "JAR=%CD%\lib\jcardsim-3.0.5.11.jar"
set "WORK=%TEMP%\smartstudent-applet-tests-%RANDOM%%RANDOM%"
mkdir "%WORK%" || exit /b 1
javac -encoding UTF-8 -nowarn -cp "%JAR%" -d "%WORK%" "%SRC%\smartstudent\*.java" "%SRC%\bankwallet\*.java" AppletRun.java
if errorlevel 1 (
    rmdir /s /q "%WORK%"
    exit /b 1
)
java -Dfile.encoding=UTF-8 -Dstdout.encoding=UTF-8 -cp "%WORK%;%JAR%" AppletRun
set "RESULT=%ERRORLEVEL%"
rmdir /s /q "%WORK%"
exit /b %RESULT%
