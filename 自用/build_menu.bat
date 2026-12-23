@echo off
setlocal
REM build_menu.bat - cross-compile suzhi_loader_menu for arm64 with the NDK.
REM Adjust NDK_ROOT to your NDK r25c path if it differs.
REM
REM Usage:
REM   build_menu.bat              (uses default NDK path)
REM   build_menu.bat C:\path\to\ndk

if not "%~1"=="" (
    set "NDK_ROOT=%~1"
) else (
    set "NDK_ROOT=C:\Users\Administrator\Desktop\android-ndk-r25c"
)

set "TOOLCHAIN=%NDK_ROOT%\toolchains\llvm\prebuilt\windows-x86_64\bin"
set "CLANG=%TOOLCHAIN%\aarch64-linux-android24-clang.cmd"

if not exist "%CLANG%" (
    echo [!!] clang not found: %CLANG%
    exit /b 1
)

set "HERE=%~dp0"

"%CLANG%" -O2 -Wall "-Wl,-z,max-page-size=0x4000" -o "%HERE%suzhi_loader_menu" "%HERE%suzhi_loader_menu.c"
if errorlevel 1 (
    echo [!!] build failed
    exit /b 1
)

echo [*] built %HERE%suzhi_loader_menu
dir "%HERE%suzhi_loader_menu"
endlocal