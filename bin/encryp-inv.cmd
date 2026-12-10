@echo off
rem Entry-point wrapper for Windows. Builds the binary on first use, then runs it.
setlocal
set "ROOT=%~dp0.."
set "EXE=%ROOT%\bin\encryp-inv-bin.exe"
if not exist "%EXE%" (
  pushd "%ROOT%"
  set CGO_ENABLED=0
  go build -trimpath -o "%EXE%" . || exit /b 3
  popd
)
"%EXE%" %*
exit /b %ERRORLEVEL%
