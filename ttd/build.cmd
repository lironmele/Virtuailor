:: Builds VirtuailorTrace.exe. Run it from an "x64 Native Tools Command Prompt for VS 2022".
:: The headers and import library come from NuGet. To build offline, extract the package to ttd\sdk yourself.
@echo off
setlocal
cd /d "%~dp0"
set VERSION=0.9.5
if not exist sdk\sdk\include\TTD\IReplayEngine.h (
    curl -fsSL -o sdk.zip https://api.nuget.org/v3-flatcontainer/microsoft.timetraveldebugging.apis/%VERSION%/microsoft.timetraveldebugging.apis.%VERSION%.nupkg || exit /b 1
    if not exist sdk mkdir sdk
    tar -xf sdk.zip -C sdk || exit /b 1
    del sdk.zip
)
cl /nologo /std:c++20 /EHsc /O2 /MT /W4 /I sdk\sdk\include VirtuailorTrace.cpp /link /LIBPATH:sdk\sdk\lib\x64 TTDReplay.lib || exit /b 1
del VirtuailorTrace.obj
