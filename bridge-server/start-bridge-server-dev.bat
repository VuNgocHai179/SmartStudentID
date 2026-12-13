@echo off
rem Starts the bridge with the technical tools (APDU monitor, chip memory, JCIDE scripts, SQLite explorer) turned on.
rem They open only on this PC. Use start-bridge-server.bat for the card office.
set SMARTID_DEV_TOOLS=1
call "%~dp0start-bridge-server.bat"
