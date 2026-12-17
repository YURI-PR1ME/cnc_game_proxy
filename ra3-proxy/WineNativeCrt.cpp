// WineNativeCrt.cpp : startup guard for Wine's built-in MSVCR80.
//
// The proxy itself loads after the game's CRT. That means this DLL can only
// arrange for the *next* launch to use Microsoft's runtime; for the current
// launch it can still stop the game and explain what happened. The registry
// override is written per application, so it is scoped to this game executable.

#include "WineNativeCrt.hpp"
#include "GameVersion.h"

#include <boost/log/trivial.hpp>
#include <iomanip>
#include <string>

namespace WineNativeCrt {
namespace {

std::string ToUtf8(const std::wstring& wide)
{
    if (wide.empty()) {
        return std::string();
    }
    const int size = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.length()),
                                         nullptr, 0, nullptr, nullptr);
    if (size <= 0) {
        return std::string();
    }
    std::string result(size, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.length()),
                        result.data(), size, nullptr, nullptr);
    return result;
}

const char* KindName(CrtKind kind)
{
    switch (kind) {
    case CrtKind::NotLoaded: return "not loaded";
    case CrtKind::Native: return "native Microsoft";
    case CrtKind::WineBuiltin: return "Wine built-in";
    default: return "unknown";
    }
}

std::wstring ReadEnvironmentString(const wchar_t* name)
{
    const DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0) {
        return {};
    }
    std::wstring value(needed, L'\0');
    const DWORD length = GetEnvironmentVariableW(name, &value[0], needed);
    if (length == 0 || length >= needed) {
        return {};
    }
    value.resize(length);
    return value;
}

void ShowWarning(const std::wstring& message)
{
    const int result = MessageBoxW(nullptr, message.c_str(), L"Cnc Online Proxy - MSVCR80",
                                   MB_OK | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND);
    if (result == 0) {
        BOOST_LOG_TRIVIAL(error) << "Wine MSVCR80 guard: MessageBoxW failed (error "
                                 << GetLastError() << ").";
    }
}

} // namespace

bool EnforceNativeMsvcr80(bool enabled)
{
    if (!enabled) {
        return false;
    }
    if (!IsWineProcess()) {
        return false;
    }

    // Only real game processes should be interrupted. This also keeps an outer
    // launcher that happens to load the proxy's winmm.dll from being stopped.
    if (!GameVersion::GetInstance().IsIdentified()) {
        BOOST_LOG_TRIVIAL(debug) << "Wine MSVCR80 guard: process is not an identified C&C game; skipping.";
        return false;
    }

    const CrtInfo crt = InspectLoadedMsvcr80();
    if (crt.kind == CrtKind::NotLoaded) {
        BOOST_LOG_TRIVIAL(info) << "Wine MSVCR80 guard: msvcr80.dll is not loaded; nothing to do.";
        return false;
    }

    BOOST_LOG_TRIVIAL(info) << "Wine MSVCR80 guard: kind=" << KindName(crt.kind)
                            << ", path=" << ToUtf8(crt.modulePath)
                            << ", imageSize=0x" << std::hex << crt.imageSize << std::dec
                            << ", fileRead=" << (crt.fileRead ? "yes" : "no")
                            << ", wineMarker=" << (crt.wineMarker ? "yes" : "no")
                            << ", wineExports=" << (crt.wineExports ? "yes" : "no");
    if (!crt.sha256.empty()) {
        BOOST_LOG_TRIVIAL(info) << "Wine MSVCR80 guard: SHA-256=" << crt.sha256;
    }

    if (crt.kind == CrtKind::Native) {
        BOOST_LOG_TRIVIAL(info) << "Wine MSVCR80 guard: Microsoft MSVCR80 is already loaded; no action needed.";
        return false;
    }
    if (crt.kind == CrtKind::Unknown) {
        // Never guess: a false positive would interrupt a working game.
        BOOST_LOG_TRIVIAL(warning) << "Wine MSVCR80 guard: could not determine whether the loaded "
                                      "MSVCR80 is Wine's built-in copy; not interrupting the game.";
        return false;
    }

    const std::wstring executablePath = ModuleFileName(nullptr);
    const std::wstring exeName = FileNameOf(executablePath);
    if (exeName.empty()) {
        BOOST_LOG_TRIVIAL(warning) << "Wine MSVCR80 guard: could not determine the game executable name; "
                                      "not interrupting the game.";
        return false;
    }

    const std::wstring overridesEnv = ReadEnvironmentString(L"WINEDLLOVERRIDES");
    if (!overridesEnv.empty()) {
        BOOST_LOG_TRIVIAL(info) << "Wine MSVCR80 guard: WINEDLLOVERRIDES=" << ToUtf8(overridesEnv);
    }

    const OverrideInfo existing = ReadOverrideInfo(exeName);
    BOOST_LOG_TRIVIAL(info) << "Wine MSVCR80 guard: executable=" << ToUtf8(executablePath)
                            << ", overrideKey=" << ToUtf8(existing.keyPath)
                            << ", msvcr80="
                            << (existing.msvcr80Present ? ToUtf8(existing.msvcr80Value) : std::string("(missing)"))
                            << ", *msvcr80="
                            << (existing.starPresent ? ToUtf8(existing.starValue) : std::string("(missing)"))
                            << ", alreadyNative=" << (existing.alreadyNative ? "yes" : "no");

    std::wstring nativePath;
    const bool nativeFound = FindMicrosoftMsvcr80(nativePath);
    if (nativeFound) {
        BOOST_LOG_TRIVIAL(info) << "Wine MSVCR80 guard: Microsoft runtime candidate=" << ToUtf8(nativePath);
    }
    else {
        BOOST_LOG_TRIVIAL(warning) << "Wine MSVCR80 guard: no Microsoft x86 MSVCR80 was found in this Wine prefix.";
    }

    if (!nativeFound) {
        // Do not write a native-only override when no Microsoft runtime is
        // available: the next launch would fail before this DLL could explain
        // what is missing. The current launch must still not continue with the
        // built-in CRT.
        std::wstring message = L"Wine's built-in MSVCR80.dll was loaded for ";
        message += exeName;
        message += L".\n\nThis can cause multiplayer desynchronisation.\n\n"
                   L"The proxy could not find the Microsoft Visual C++ 2005 SP1 (x86) "
                   L"runtime in this Wine prefix, so it did not change the runtime setting.\n\n"
                   L"This launch will now end. Install Microsoft Visual C++ 2005 SP1 (x86) "
                   L"into this Wine prefix, then restart the game.";
        BOOST_LOG_TRIVIAL(warning) << "Wine MSVCR80 guard: interrupting startup because the game loaded "
                                      "Wine's MSVCR80 and the Microsoft runtime is not installed.";
        ShowWarning(message);
        return true;
    }

    if (existing.alreadyNative) {
        std::wstring message = L"Wine's built-in MSVCR80.dll was loaded for ";
        message += exeName;
        message += L" even though the Microsoft MSVCR80 override is already set.\n\n"
                   L"This can cause multiplayer desynchronisation.\n\n"
                   L"If your launcher sets WINEDLLOVERRIDES for msvcr80, remove it or set it to native. "
                   L"Also make sure the Microsoft Visual C++ 2005 SP1 (x86) runtime is installed.\n\n"
                   L"This launch will now end. Fix this and restart the game.";
        BOOST_LOG_TRIVIAL(error) << "Wine MSVCR80 guard: the native override is already set, but this "
                                    "process still loaded Wine's MSVCR80. Check WINEDLLOVERRIDES and the "
                                    "installed runtime.";
        ShowWarning(message);
        return true;
    }

    const OverrideInfo applied = ApplyNativeOverride(exeName);
    if (!applied.wrote) {
        std::wstring message = L"Wine's built-in MSVCR80.dll was loaded for ";
        message += exeName;
        message += L".\n\nThis can cause multiplayer desynchronisation.\n\n"
                   L"The proxy failed to write the Microsoft MSVCR80 override for this game "
                   L"(Wine registry error ";
        message += std::to_wstring(static_cast<long long>(applied.lastError));
        message += L").\n\nThis launch will now end. Fix the Wine registry permissions, "
                   L"or set \"wine.nativeMSVCR80\": false in config.json, then restart the game.";
        BOOST_LOG_TRIVIAL(error) << "Wine MSVCR80 guard: failed to write the native override (error "
                                 << applied.lastError << ").";
        ShowWarning(message);
        return true;
    }

    std::wstring message = L"Wine's built-in MSVCR80.dll was loaded for ";
    message += exeName;
    message += L".\n\nThis can cause multiplayer desynchronisation.\n\n"
               L"The proxy has set the Microsoft MSVCR80 override for this game. "
               L"This launch will now end. Restart the game to load the Microsoft runtime.";
    BOOST_LOG_TRIVIAL(warning) << "Wine MSVCR80 guard: applied the Microsoft override and interrupted "
                                  "startup so this launch cannot continue with Wine's MSVCR80.";
    ShowWarning(message);
    return true;
}

} // namespace WineNativeCrt
