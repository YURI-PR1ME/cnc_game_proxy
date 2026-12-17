#pragma once

// Wine's MSVCR80 handling for the game process.
//
// The game imports MSVCR80.dll (for RA3 1.12 it is the first import) before it
// reaches WINMM.dll, so a value written to Wine's registry from this DLL can
// only affect the *next* launch. This header contains the detection and
// registry helpers; WineNativeCrt.cpp contains the user-facing startup guard
// that uses them.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>

#include <cstring>
#include <string>
#include <string.h>
#include <utility>
#include <vector>
#include <wchar.h>

namespace WineNativeCrt {

enum class CrtKind {
    NotLoaded,
    Native,
    WineBuiltin,
    Unknown,
};

struct CrtInfo {
    CrtKind kind = CrtKind::NotLoaded;
    std::wstring modulePath;
    DWORD imageSize = 0;
    bool fileRead = false;
    bool wineMarker = false;
    bool wineExports = false;
    std::string sha256;
};

struct OverrideInfo {
    std::wstring keyPath;
    std::wstring msvcr80Value;
    std::wstring starValue;
    bool msvcr80Present = false;
    bool starPresent = false;
    bool alreadyNative = false;
    bool wrote = false;
    LONG lastError = ERROR_SUCCESS;
};

inline std::wstring ModuleFileName(HMODULE module)
{
    std::wstring buffer(MAX_PATH, L'\0');
    for (;;) {
        const DWORD length = GetModuleFileNameW(module, &buffer[0], static_cast<DWORD>(buffer.size()));
        if (length == 0) {
            return {};
        }
        if (length < buffer.size()) {
            buffer.resize(length);
            return buffer;
        }
        if (buffer.size() >= 32768) {
            buffer.resize(length);
            return buffer;
        }
        buffer.resize(buffer.size() * 2);
    }
}

inline std::wstring FileNameOf(const std::wstring& path)
{
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

inline std::wstring WindowsDirectory()
{
    std::wstring buffer(MAX_PATH, L'\0');
    for (;;) {
        const UINT length = GetWindowsDirectoryW(&buffer[0], static_cast<UINT>(buffer.size()));
        if (length == 0) {
            return {};
        }
        if (length < buffer.size()) {
            buffer.resize(length);
            return buffer;
        }
        buffer.resize(static_cast<size_t>(length) + 1);
    }
}

inline DWORD ImageSizeOfModule(HMODULE module)
{
    const auto* base = reinterpret_cast<const BYTE*>(module);
    if (!base) {
        return 0;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return 0;
    }
    if (dos->e_lfanew <= 0) {
        return 0;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return 0;
    }
    return nt->OptionalHeader.SizeOfImage;
}

inline bool ReadWholeFile(const std::wstring& path, std::vector<BYTE>& data)
{
    data.clear();
    const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > (64LL << 20)) {
        CloseHandle(file);
        return false;
    }
    data.resize(static_cast<size_t>(size.QuadPart));
    size_t total = 0;
    while (total < data.size()) {
        const size_t remaining = data.size() - total;
        const DWORD chunk = static_cast<DWORD>(remaining < (1u << 20) ? remaining : (1u << 20));
        DWORD got = 0;
        if (!ReadFile(file, data.data() + total, chunk, &got, nullptr) || got == 0) {
            break;
        }
        total += got;
    }
    CloseHandle(file);
    if (total != data.size()) {
        data.clear();
        return false;
    }
    return true;
}

inline bool HasWineBuiltinMarker(const std::vector<BYTE>& data)
{
    static const char marker[] = "Wine builtin DLL";
    const size_t markerSize = sizeof(marker) - 1;
    if (data.size() < markerSize) {
        return false;
    }
    for (size_t i = 0; i + markerSize <= data.size(); ++i) {
        if (std::memcmp(data.data() + i, marker, markerSize) == 0) {
            return true;
        }
    }
    return false;
}

inline std::string Sha256Of(const std::vector<BYTE>& data)
{
    HCRYPTPROV provider = 0;
    if (!CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
        !CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        return {};
    }
    HCRYPTHASH hash = 0;
    if (!CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash)) {
        CryptReleaseContext(provider, 0);
        return {};
    }
    bool ok = CryptHashData(hash, data.data(), static_cast<DWORD>(data.size()), 0) != 0;
    BYTE digest[32] = {};
    DWORD digestSize = sizeof(digest);
    if (ok) {
        ok = CryptGetHashParam(hash, HP_HASHVAL, digest, &digestSize, 0) != 0 &&
             digestSize == sizeof(digest);
    }
    CryptDestroyHash(hash);
    CryptReleaseContext(provider, 0);
    if (!ok) {
        return {};
    }
    static const char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(sizeof(digest) * 2);
    for (BYTE byte : digest) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 0x0F]);
    }
    return result;
}

inline bool IsWineProcess()
{
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    return ntdll != nullptr && GetProcAddress(ntdll, "wine_get_version") != nullptr;
}

inline CrtInfo InspectLoadedMsvcr80()
{
    CrtInfo info;
    const HMODULE module = GetModuleHandleW(L"msvcr80.dll");
    if (!module) {
        return info;
    }

    info.modulePath = ModuleFileName(module);
    info.imageSize = ImageSizeOfModule(module);

    const char* const wineExports[] = {
        "__wine_dbg_output",
        "__wine_dbg_header",
        "__wine_dbg_strdup",
        "__wine_dbg_get_channel_flags",
    };
    for (const char* name : wineExports) {
        if (GetProcAddress(module, name) != nullptr) {
            info.wineExports = true;
            break;
        }
    }

    std::vector<BYTE> contents;
    if (!info.modulePath.empty() && ReadWholeFile(info.modulePath, contents)) {
        info.fileRead = true;
        info.wineMarker = HasWineBuiltinMarker(contents);
        info.sha256 = Sha256Of(contents);
    }

    // The marker and the __wine debug exports are independent signs that the
    // loaded module is Wine's implementation. Absence of both after a
    // successful read means the process loaded a real Microsoft CRT.
    if (info.wineMarker || info.wineExports) {
        info.kind = CrtKind::WineBuiltin;
    }
    else if (info.fileRead) {
        info.kind = CrtKind::Native;
    }
    else {
        info.kind = CrtKind::Unknown;
    }
    return info;
}

inline bool IsMicrosoftMsvcr80File(const std::wstring& path)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        return false;
    }
    std::vector<BYTE> contents;
    if (!ReadWholeFile(path, contents)) {
        return false;
    }
    return !HasWineBuiltinMarker(contents);
}

inline bool FindMicrosoftMsvcr80(std::wstring& foundPath)
{
    foundPath.clear();
    const std::wstring windir = WindowsDirectory();
    if (windir.empty()) {
        return false;
    }

    // Windows/Wine resolve the game's Microsoft.VC80.CRT manifest dependency
    // through WinSxS. A loose msvcr80.dll next to the executable is ignored in
    // that case, so only look at locations the loader can actually select.
    WIN32_FIND_DATAW entry{};
    const std::wstring pattern = windir + L"\\WinSxS\\x86_microsoft.vc80.crt_*";
    HANDLE find = FindFirstFileW(pattern.c_str(), &entry);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if ((entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                continue;
            }
            std::wstring candidate = windir + L"\\WinSxS\\" + entry.cFileName + L"\\msvcr80.dll";
            if (IsMicrosoftMsvcr80File(candidate)) {
                foundPath = std::move(candidate);
                FindClose(find);
                return true;
            }
        } while (FindNextFileW(find, &entry));
        FindClose(find);
    }

    const wchar_t* const fallbackPaths[] = {
        L"\\System32\\msvcr80.dll",
        L"\\SysWOW64\\msvcr80.dll",
    };
    for (const wchar_t* relative : fallbackPaths) {
        std::wstring candidate = windir + relative;
        if (IsMicrosoftMsvcr80File(candidate)) {
            foundPath = std::move(candidate);
            return true;
        }
    }
    return false;
}

inline std::wstring AppDefaultsKeyPath(const std::wstring& exeName)
{
    return std::wstring(L"Software\\Wine\\AppDefaults\\") + exeName + L"\\DllOverrides";
}

inline bool ReadRegistryString(HKEY root, const std::wstring& keyPath, const wchar_t* valueName, std::wstring& value)
{
    value.clear();
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, keyPath.c_str(), 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD size = 0;
    LONG result = RegQueryValueExW(key, valueName, nullptr, &type, nullptr, &size);
    if (result != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || size < sizeof(wchar_t)) {
        RegCloseKey(key);
        return false;
    }
    std::wstring buffer(size / sizeof(wchar_t), L'\0');
    result = RegQueryValueExW(key, valueName, nullptr, &type,
                              reinterpret_cast<LPBYTE>(&buffer[0]), &size);
    RegCloseKey(key);
    if (result != ERROR_SUCCESS) {
        return false;
    }
    buffer.resize(size / sizeof(wchar_t));
    while (!buffer.empty() && buffer.back() == L'\0') {
        buffer.pop_back();
    }
    value = std::move(buffer);
    return true;
}

inline LONG WriteRegistryString(HKEY root, const std::wstring& keyPath, const wchar_t* valueName, const std::wstring& value)
{
    HKEY key = nullptr;
    LONG result = RegCreateKeyExW(root, keyPath.c_str(), 0, nullptr, 0,
                                  KEY_SET_VALUE | KEY_QUERY_VALUE, nullptr, &key, nullptr);
    if (result != ERROR_SUCCESS) {
        return result;
    }
    result = RegSetValueExW(key, valueName, 0, REG_SZ,
                            reinterpret_cast<const BYTE*>(value.c_str()),
                            static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(key);
    return result;
}

inline OverrideInfo ReadOverrideInfo(const std::wstring& exeName)
{
    OverrideInfo info;
    info.keyPath = AppDefaultsKeyPath(exeName);
    info.msvcr80Present = ReadRegistryString(HKEY_CURRENT_USER, info.keyPath, L"msvcr80", info.msvcr80Value);
    info.starPresent = ReadRegistryString(HKEY_CURRENT_USER, info.keyPath, L"*msvcr80", info.starValue);
    info.alreadyNative = info.msvcr80Present && info.starPresent &&
                         _wcsicmp(info.msvcr80Value.c_str(), L"native") == 0 &&
                         _wcsicmp(info.starValue.c_str(), L"native") == 0;
    return info;
}

inline OverrideInfo ApplyNativeOverride(const std::wstring& exeName)
{
    OverrideInfo info = ReadOverrideInfo(exeName);
    if (info.alreadyNative) {
        return info;
    }

    const std::wstring native = L"native";
    LONG result = WriteRegistryString(HKEY_CURRENT_USER, info.keyPath, L"msvcr80", native);
    if (result == ERROR_SUCCESS) {
        result = WriteRegistryString(HKEY_CURRENT_USER, info.keyPath, L"*msvcr80", native);
    }
    if (result == ERROR_SUCCESS) {
        std::wstring checkMsvcr80;
        std::wstring checkStar;
        if (!ReadRegistryString(HKEY_CURRENT_USER, info.keyPath, L"msvcr80", checkMsvcr80) ||
            !ReadRegistryString(HKEY_CURRENT_USER, info.keyPath, L"*msvcr80", checkStar) ||
            _wcsicmp(checkMsvcr80.c_str(), L"native") != 0 ||
            _wcsicmp(checkStar.c_str(), L"native") != 0) {
            result = ERROR_WRITE_FAULT;
        }
    }
    info.lastError = result;
    info.wrote = result == ERROR_SUCCESS;
    return info;
}

// Called at startup, before the proxy installs any hooks. Under Wine, if this
// process loaded Wine's MSVCR80, it writes the Microsoft override for the game
// and prompts the user. Returns true when the caller must end this process so
// the current (already loaded) Wine CRT cannot be used for a match.
bool EnforceNativeMsvcr80(bool enabled);

} // namespace WineNativeCrt
