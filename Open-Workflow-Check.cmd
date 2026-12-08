@echo off
setlocal
where py >nul 2>nul
if %errorlevel% equ 0 (
  py -3 "%~dp0tools\workflow_preview.py"
  goto end
)
where python >nul 2>nul
if %errorlevel% equ 0 (
  python "%~dp0tools\workflow_preview.py"
  goto end
)
echo Python is needed only for this local preview.
echo For no-install use, open the published Workflow Check website.
pause
:end
endlocal
