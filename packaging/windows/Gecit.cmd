@echo off
rem Geçit'i yönetici olarak başlatır / starts Geçit as Administrator
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
cd /d "%~dp0"
if not exist "%~dp0wintun.dll" (
  echo wintun.dll bulunamadi. https://www.wintun.net adresinden indirin ve
  echo bin\amd64\wintun.dll dosyasini bu klasore kopyalayin.
  echo.
  echo wintun.dll is missing. Download it from https://www.wintun.net and copy
  echo bin\amd64\wintun.dll into this folder.
  pause
  exit /b 1
)
title Gecit
"%~dp0gecit.exe" app
