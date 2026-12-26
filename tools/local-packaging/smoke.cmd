@echo off
setlocal
set "VSROOT="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
set "VSLIST=%RUNNER_TEMP%\thermion-package-vsroot.txt"
if not exist "%VSWHERE%" exit /b 2
"%VSWHERE%" -latest -version "[17.0,18.0)" -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath > "%VSLIST%"
if errorlevel 1 exit /b 2
set /p VSROOT=<"%VSLIST%"
if not defined VSROOT exit /b 2
call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 3
pwsh -NoProfile -File "%~dp0..\..\tests\core\portable-smoke.ps1" -Exe "%RUNNER_TEMP%\thermion-synthetic-packaging\THERMION-Synthetic-Preview.exe"
exit /b %ERRORLEVEL%
