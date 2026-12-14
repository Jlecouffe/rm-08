@echo off
REM ============================================================
REM  Lecture SWD des registres GPIO du RM-08 via OpenOCD portable
REM  PREREQUIS : radio ALLUMEE en RECEPTION, 3 fils cables
REM  (carte GND->ST-Link br.3, D0->br.2 SWDIO, CLK->br.6 SWCLK),
REM  ST-Link branche en USB.  On ne fait que LIRE.
REM ============================================================
cd /d "%~dp0"
set OCD=xpack-openocd-0.12.0-7\bin\openocd.exe
set SCRIPTS=xpack-openocd-0.12.0-7\openocd\scripts

echo Lecture en cours...
"%OCD%" -s "%SCRIPTS%" -f rm08_read.cfg > dump.txt 2>&1

echo.
type dump.txt
echo.
echo ============================================================
echo  Sortie sauvegardee dans : %~dp0dump.txt
echo  Etape suivante : python decode_gpio.py dump.txt
echo  (ou colle-moi le contenu de dump.txt)
echo ============================================================
pause
