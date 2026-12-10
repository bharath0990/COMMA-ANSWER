@echo off
if not exist "..\dist\release" mkdir "..\dist\release"
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe ^
  /nologo ^
  /target:winexe ^
  /platform:anycpu ^
  /optimize+ ^
  /debug- ^
  /win32manifest:app.manifest ^
  /win32icon:CommaAnswer.ico ^
  /out:"..\dist\release\CommaAnswer.exe" ^
  /reference:System.dll ^
  /reference:System.Core.dll ^
  /reference:System.Drawing.dll ^
  /reference:System.Net.Http.dll ^
  /reference:System.Security.dll ^
  /reference:System.Web.Extensions.dll ^
  /reference:System.Windows.Forms.dll ^
  *.cs
