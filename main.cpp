#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <commdlg.h>
#include <iostream>
#include <fstream>
#include <string>
#include <cwchar>
#include <cmath>
#include <vector>
#include <algorithm>

const wchar_t* CLASS_NAME = L"FileToolClass";

const int ID_EDIT_FILE  = 101;
const int ID_BTN_BROWSE = 102;
const int ID_EDIT_SIZE  = 103;
const int ID_BTN_SPLIT  = 104;
const int ID_BTN_MERGE  = 105;
const int ID_BTN_HASH   = 106;
const int ID_EDIT_HASH  = 107;
const int ID_BTN_CHECK  = 108;
const int ID_BTN_MASK   = 109;

HWND g_editFile, g_editSize, g_editHash, g_status;

struct FileSig
{
    const wchar_t* name;      // как назовём в сообщении
    unsigned char  bytes[16];  // байты сигнатуры
    int            len;       // сколько байтов проверять
    int            offset;    // где искать (обычно 0)
};

// ================================================================
//  Таблица сигнатур
// ================================================================
const FileSig g_sigs[] =
{
    {L"Исполняемый файл Windows (EXE/DLL, PE)",  {0x4D,0x5A},                                   2, 0},
    {L"Замаскированный (EXE/DLL, PE)",			 {0x4D,0x46},                                   2, 0},
    {L"Документ PDF",                            {0x25,0x50,0x44,0x46},                         4, 0},
    {L"Архив ZIP (в т.ч. docx/xlsx/jar/apk)",    {0x50,0x4B,0x03,0x04},                         4, 0},
    {L"Архив RAR",                               {0x52,0x61,0x72,0x21,0x1A,0x07},               6, 0},
    {L"Архив 7-Zip",                             {0x37,0x7A,0xBC,0xAF,0x27,0x1C},               6, 0},
    {L"Сжатый файл GZIP (.gz)",                  {0x1F,0x8B},                                   2, 0},
    {L"Сжатый файл XZ",                          {0xFD,0x37,0x7A,0x58,0x5A,0x00},               6, 0},
    {L"Изображение JPEG",                        {0xFF,0xD8,0xFF},                              3, 0},
    {L"Изображение PNG",                         {0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A},     8, 0},
    {L"Изображение GIF",                         {0x47,0x49,0x46},                              3, 0},
    {L"Изображение BMP",                         {0x42,0x4D},                                   2, 0},
    {L"Звук MP3 (тег ID3)",                      {0x49,0x44,0x33},                              3, 0},
    {L"Аудио FLAC",                              {0x66,0x4C,0x61,0x43},                         4, 0},
    {L"Видео MP4/MOV (метка ftyp)",              {0x66,0x74,0x79,0x70},                         4, 4},
    {L"Контейнер RIFF (WAV/AVI)",                {0x52,0x49,0x46,0x46},                         4, 0},
    {L"Старый документ Office или MSI (OLE)",    {0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1},     8, 0},
    {L"Документ RTF",                            {0x7B,0x5C,0x72,0x74,0x66,0x31},				6, 0},
    {L"Исполняемый Linux (ELF)",                 {0x7F,0x45,0x4C,0x46},                         4, 0},
    {L"Текст UTF‑16 (с BOM)",                  {0xFF,0xFE},                                     2, 0},
    {L"Текст UTF‑8 (с BOM)",                   {0xEF,0xBB,0xBF},                                 3, 0},
    {L"HTML-документ",                          {0x3C,0x21,0x44,0x4F,0x43,0x54,0x59,0x50,0x45}, 9, 0}, // <!DOCTYPE
    {L"XML-документ",                           {0x3C,0x3F,0x78,0x6D,0x6C},                      5, 0}  // <?xml

};

static const BYTE PE_SIGNATURE[] = {0x4D, 0x5A}; //MZ - обычный PE заголовок
static const BYTE MASK_SIGNATURE[] = {0x4D, 0x46}; //MF - замаскированный PE

const int SIG_COUNT = sizeof(g_sigs) / sizeof(g_sigs[0]);

// ================================================================
//  SHA-256
// ================================================================
struct ShaCtx
{
    unsigned int state[8];
    unsigned long long bitlen;
    unsigned char data[64];
    unsigned int datalen;
};

const unsigned int SHA_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

unsigned int RotR(unsigned int x, int n)
{
    return (x >> n) | (x << (32 - n));
}

void ShaInit(ShaCtx& c)
{
    c.datalen = 0;
    c.bitlen  = 0;
    c.state[0] = 0x6a09e667; c.state[1] = 0xbb67ae85;
    c.state[2] = 0x3c6ef372; c.state[3] = 0xa54ff53a;
    c.state[4] = 0x510e527f; c.state[5] = 0x9b05688c;
    c.state[6] = 0x1f83d9ab; c.state[7] = 0x5be0cd19;
}

void ShaTransform(ShaCtx& c, const unsigned char* chunk)
{
    unsigned int w[64];
    unsigned int a, b, cc, d, e, f, g, h, t1, t2;

    for (int i = 0; i < 16; i++)
        w[i] = ((unsigned int)chunk[i*4]     << 24) |
               ((unsigned int)chunk[i*4 + 1] << 16) |
               ((unsigned int)chunk[i*4 + 2] << 8)  |
               ((unsigned int)chunk[i*4 + 3]);

    for (int i = 16; i < 64; i++)
    {
        unsigned int s0 = RotR(w[i-15], 7) ^ RotR(w[i-15], 18) ^ (w[i-15] >> 3);
        unsigned int s1 = RotR(w[i-2], 17) ^ RotR(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }

    a = c.state[0]; b = c.state[1]; cc = c.state[2]; d = c.state[3];
    e = c.state[4]; f = c.state[5]; g  = c.state[6]; h = c.state[7];

    for (int i = 0; i < 64; i++)
    {
        unsigned int S1 = RotR(e, 6) ^ RotR(e, 11) ^ RotR(e, 25);
        unsigned int ch = (e & f) ^ (~e & g);
        t1 = h + S1 + ch + SHA_K[i] + w[i];
        unsigned int S0 = RotR(a, 2) ^ RotR(a, 13) ^ RotR(a, 22);
        unsigned int maj = (a & b) ^ (a & cc) ^ (b & cc);
        t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }

    c.state[0] += a; c.state[1] += b; c.state[2] += cc; c.state[3] += d;
    c.state[4] += e; c.state[5] += f; c.state[6] += g;  c.state[7] += h;
}

void ShaUpdate(ShaCtx& c, const unsigned char* data, size_t len)
{
    for (size_t i = 0; i < len; i++)
    {
        c.data[c.datalen++] = data[i];
        if (c.datalen == 64)
        {
            ShaTransform(c, c.data);
            c.bitlen += 512;
            c.datalen = 0;
        }
    }
}

void ShaFinal(ShaCtx& c, unsigned char out[32])
{
    // 0x80 + нули, чтобы длина стала кратна 56 байтам
    unsigned char pad = 0x80;
    ShaUpdate(c, &pad, 1);
    unsigned char zero = 0;
    while (c.datalen != 56) ShaUpdate(c, &zero, 1);
    c.bitlen += (unsigned long long)(0 + 1) * 8;   // байты добивки уже посчитаны

    // примечание: корректная длина сообщения в битах:
    unsigned long long totalBits = c.bitlen;
    for (int i = 0; i < 8; i++)
        c.data[c.datalen + i] =
            (unsigned char)(totalBits >> (56 - i * 8));

    ShaTransform(c, c.data);

    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++)
            out[i + j*4] = (unsigned char)(c.state[j] >> (24 - i*8));
}

// ================================================================
//  Подсчёт SHA-256 файла
// ================================================================
static BYTE g_buffer[65536];

bool HashFile(const std::wstring& path, std::wstring& hexOut, std::wstring& err)
{
    HANDLE in = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (in == INVALID_HANDLE_VALUE)
    {
        err = L"Не удалось открыть файл: " + path;
        return false;
    }

    ShaCtx c;
    ShaInit(c);

    DWORD rd = 0;
    while (ReadFile(in, g_buffer, sizeof(g_buffer), &rd, NULL) && rd > 0)
        ShaUpdate(c, g_buffer, rd);

    unsigned char digest[32];
    ShaFinal(c, digest);
    CloseHandle(in);

    static const wchar_t* HEX = L"0123456789abcdef";
    hexOut.clear();
    for (int i = 0; i < 32; i++)
    {
        hexOut += HEX[digest[i] >> 4];
        hexOut += HEX[digest[i] & 0x0F];
    }
    return true;
}

// Пишет "<путь>.sha256": hex-хэш + имя файла (формат совместим с sha256sum)
static bool SaveChecksum(const wchar_t* filePath, const std::wstring& hex)
{
    // 1. Имя файла в UTF-8 — чтобы кириллица в пути не поломалась
    char pathA[MAX_PATH * 4];
    WideCharToMultiByte(CP_UTF8, 0, filePath, -1,
                        pathA, sizeof(pathA), NULL, NULL);

    // 2. Hex-хэш в узкую строку (мы его только что получили как wchar_t)
    char hexA[65];
    size_t copied = 0;
    wcstombs_s(&copied, hexA, sizeof(hexA), hex.c_str(), _TRUNCATE);

    // 3. Строка формата sha256sum: "хэш  имя" (именно два пробела)
    char lineA[MAX_PATH * 4 + 80];
    snprintf(lineA, sizeof(lineA), "%s  %s\r\n", hexA, pathA);

    // 4. Выходной файл: к пути добавляем ".sha256"
    wchar_t outPath[MAX_PATH + 16];
    swprintf(outPath, sizeof(outPath) / sizeof(outPath[0]),
             L"%ls.sha256", filePath);

    HANDLE h = CreateFileW(outPath, GENERIC_WRITE, 0, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return false;

    DWORD written = 0;
    BOOL ok = WriteFile(h, lineA, (DWORD)strlen(lineA), &written, NULL);
    CloseHandle(h);
    return ok && written == (DWORD)strlen(lineA);
}

// Читает файл целиком в память
static bool ReadWholeFile(const wchar_t* path, std::vector<BYTE>& data,
                          wchar_t* err, size_t errSize)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
    {
        swprintf(err, errSize, L"Не удалось открыть файл, ошибка %lu", GetLastError());
        return false;
    }
    LARGE_INTEGER li; li.QuadPart = 0;
    if (!GetFileSizeEx(h, &li))
    {
        swprintf(err, errSize, L"Ошибка получения размера, ошибка %lu", GetLastError());
        CloseHandle(h);
        return false;
    }
    data.resize((size_t)li.QuadPart);
    DWORD total = (DWORD)li.QuadPart;   // файлы больше 4 ГБ не поддерживаем
    DWORD got = 0;
    BOOL ok = TRUE;
    if (total > 0)
        ok = ReadFile(h, data.data(), total, &got, NULL);
    CloseHandle(h);
    if (!ok || got != total)
    {
        swprintf(err, errSize, L"Не удалось прочитать файл целиком");
        return false;
    }
    return true;
}

// Ищет в папке dir файлы *.sha256, у которых первый токен совпадает с hex.
// foundName — имя найденного файла сумм (пусто, если не найден).
static bool VerifyAgainstChecksums(const std::wstring& dir,
                                   const std::wstring& hex,
                                   std::wstring& foundName,
                                   std::wstring& err)
{
    foundName.clear();
    std::wstring mask = dir + L"\\*.sha256";

    WIN32_FIND_DATAW fd;
    HANDLE find = FindFirstFileW(mask.c_str(), &fd);
    if (find == INVALID_HANDLE_VALUE)
    {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND)
            return true;   // рядом нет ни одной суммы — не ошибка
        err = L"Ошибка поиска .sha256, код " + std::to_wstring(e);
        return false;
    }

    do
    {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;

        std::wstring full = dir + L"\\" + fd.cFileName;
        std::vector<BYTE> data;
        wchar_t rerr[256];
        if (!ReadWholeFile(full.c_str(), data, rerr, 256))
            continue;      // не читается — пропускаем и идём дальше

        // файл сумм хранится в байтах (мы так его и писали) — переводим в wchar_t
        int wlen = MultiByteToWideChar(CP_UTF8, 0,
                                       (const char*)data.data(),
                                       (int)data.size(), NULL, 0);
        if (wlen <= 0) continue;
        std::wstring text((size_t)wlen, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, (const char*)data.data(),
                            (int)data.size(), &text[0], wlen);

        // первый токен строки — хэш (формат sha256sum: "хэш  имя")
        size_t sp = text.find_first_of(L" \t\r\n");
        std::wstring tok = (sp == std::wstring::npos) ? text : text.substr(0, sp);
        if (tok.size() != 64) continue;   // не похоже на SHA-256 — пропускаем

        if (_wcsicmp(tok.c_str(), hex.c_str()) == 0)
        {
            foundName = fd.cFileName;
            break;
        }
    } while (FindNextFileW(find, &fd));

    FindClose(find);
    return true;
}

// Возвращает человекочитаемый размер в буфере msg (размер bufSize)
// Пример: 1024 -> "1.00 KB", 1048576 -> "1.00 MB"
void FormatSize(long long bytes, wchar_t* msg, size_t bufSize)
{
    const wchar_t* units[] = {L"B", L"KB", L"MB", L"GB", L"TB"};
    int unitIdx = 0;
    double size = static_cast<double>(bytes);

    // Подбираем подходящую единицу
    while (size >= 1024.0 && unitIdx < 4)
    {
        size /= 1024.0;
        unitIdx++;
    }

    // Форматируем с двумя знаками после запятой
    swprintf(msg, bufSize, L"%.2f %ls", size, units[unitIdx]);
}

// ---------- разбор размера: "10b", "512kb", "1mb" ----------
long long ParseSize(std::wstring s, bool& ok)
{
    ok = false;
    std::wstring norm;
    for (size_t i = 0; i < s.size(); i++)
    {
        wchar_t ch = s[i];
        if (ch == L' ' || ch == L'\t') continue;
        if (ch >= L'A' && ch <= L'Z') ch = ch - L'A' + L'a';   // только латиница
        norm += ch;
    }

    size_t i = norm.size();
    while (i > 0 && norm[i-1] >= L'a' && norm[i-1] <= L'z') i--;

    std::wstring unit = norm.substr(i);
    std::wstring num  = norm.substr(0, i);

    long long mult;
    if (unit == L"" || unit == L"b")        mult = 1;
    else if (unit == L"k" || unit == L"kb") mult = 1024;
    else if (unit == L"m" || unit == L"mb") mult = 1024LL * 1024;
    else if (unit == L"g" || unit == L"gb") mult = 1024LL * 1024 * 1024;
    else return 0;

    if (num.empty()) return 0;
    long long n = 0;
    for (size_t j = 0; j < num.size(); j++)
    {
        if (num[j] < L'0' || num[j] > L'9') return 0;
        n = n * 10 + (num[j] - L'0');
    }
    ok = (n > 0);
    return n * mult;
}

//Проверка на текстовый файл
bool IsLikelyText(const BYTE* data, DWORD len)
{
    int printable = 0;
    for (DWORD i = 0; i < len; ++i)
    {
        BYTE b = data[i];
        // Печатные ASCII: 32–126, плюс табуляция (9), LF (10), CR (13)
        if ((b >= 32 && b <= 126) || b == 9 || b == 10 || b == 13)
            ++printable;
    }
    // Считаем текстом, если 90% и более байтов — печатные
    return (printable * 100 / len) >= 90;
}


// ---------- разрезание ----------
bool SplitFile(const std::wstring& path, long long partSize, std::wstring& err)
{
    HANDLE in = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (in == INVALID_HANDLE_VALUE)
    {
        err = L"Не удалось открыть файл: " + path;
        return false;
    }

    LARGE_INTEGER li;
    GetFileSizeEx(in, &li);
    long long total = li.QuadPart;

    size_t slash = path.find_last_of(L"\\/");
    size_t dot   = path.find_last_of(L'.');
    std::wstring base = (slash != std::wstring::npos &&
                         dot != std::wstring::npos && dot > slash)
                        ? path.substr(0, dot) : path;

    long long remaining = total;
    int index = 0;
    while (remaining > 0)
    {
        wchar_t partPath[MAX_PATH];
        wsprintfW(partPath, L"%s.part%03d", base.c_str(), index);

        long long toWrite = remaining < partSize ? remaining : partSize;
        HANDLE out = CreateFileW(partPath, GENERIC_WRITE, 0, NULL,
                                 CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (out == INVALID_HANDLE_VALUE)
        {
            CloseHandle(in);
            err = L"Не удалось создать: " + std::wstring(partPath);
            return false;
        }

        long long written = 0;
        while (written < toWrite)
        {
            long long left = toWrite - written;
            DWORD chunk = (DWORD)(left < 65536 ? left : 65536);
            DWORD rd = 0;
            if (!ReadFile(in, g_buffer, chunk, &rd, NULL) || rd == 0) break;
            DWORD wr = 0;
            WriteFile(out, g_buffer, rd, &wr, NULL);
            written += wr;
        }
        CloseHandle(out);
        remaining -= written;
        index++;
    }
    CloseHandle(in);
    return true;
}

// ---------- склейка ----------
bool MergeParts(const std::wstring& firstPart, const std::wstring& outPath,
                std::wstring& err)
{
    size_t slash = firstPart.find_last_of(L"\\/");
    std::wstring dir  = (slash == std::wstring::npos)
                        ? L"" : firstPart.substr(0, slash + 1);
    std::wstring name = (slash == std::wstring::npos)
                        ? firstPart : firstPart.substr(slash + 1);

    size_t p = name.find(L".part");
    if (p == std::wstring::npos)
    {
        err = L"Выбранный файл не является частью (нет .partNNN)";
        return false;
    }
    size_t stemLen = p;
    std::wstring pattern = dir + name.substr(0, p) + L".part*";

    std::vector<std::pair<int, std::wstring> > parts;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
    {
        err = L"Части не найдены рядом с выбранной";
        return false;
    }
    do
    {
        std::wstring fn = fd.cFileName;
        std::wstring numStr = fn.substr(stemLen + 5);
        if (!numStr.empty() &&
            numStr.find_first_not_of(L"0123456789") == std::wstring::npos)
            parts.push_back(std::make_pair(_wtoi(numStr.c_str()), dir + fn));
    }
    while (FindNextFileW(h, &fd));
    FindClose(h);

    std::sort(parts.begin(), parts.end());

    HANDLE out = CreateFileW(outPath.c_str(), GENERIC_WRITE, 0, NULL,
                             CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out == INVALID_HANDLE_VALUE)
    {
        err = L"Не удалось создать выходной файл";
        return false;
    }

    for (size_t i = 0; i < parts.size(); i++)
    {
        HANDLE in = CreateFileW(parts[i].second.c_str(), GENERIC_READ,
                                FILE_SHARE_READ, NULL, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL, NULL);
        if (in == INVALID_HANDLE_VALUE)
        {
            CloseHandle(out);
            err = L"Не удалось открыть: " + parts[i].second;
            return false;
        }
        DWORD rd = 0;
        while (ReadFile(in, g_buffer, 65536, &rd, NULL) && rd > 0)
        {
            DWORD wr = 0;
            WriteFile(out, g_buffer, rd, &wr, NULL);
        }
        CloseHandle(in);
    }
    CloseHandle(out);
    return true;
}

// ---------- выбор файлов ----------
bool PickFile(HWND hwnd, wchar_t* buf, bool save)
{
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = hwnd;
    ofn.lpstrFile   = buf;
    ofn.nMaxFile    = MAX_PATH;
    ofn.lpstrFilter = L"Все файлы\0*.*\0";
    ofn.Flags       = OFN_OVERWRITEPROMPT | OFN_FILEMUSTEXIST;
    return save ? GetSaveFileNameW(&ofn) : GetOpenFileNameW(&ofn);
}

void Status(const wchar_t* text) { SetWindowTextW(g_status, text); }

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg)
    {
    case WM_CREATE:
    {
        HINSTANCE hi = GetModuleHandleW(NULL);
        HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

        auto Label = [&](const wchar_t* t, int x, int y, int w) {
            HWND h = CreateWindowW(L"STATIC", t, WS_CHILD | WS_VISIBLE,
                                   x, y, w, 20, hwnd, NULL, hi, NULL);
            SendMessageW(h, WM_SETFONT, (WPARAM)font, TRUE);
        };
        auto Edit = [&](int id, int x, int y, int w, bool ro) {
            HWND h = CreateWindowW(L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL |
                (ro ? ES_READONLY : 0),
                x, y, w, 22, hwnd, (HMENU)(INT_PTR)id, hi, NULL);
            SendMessageW(h, WM_SETFONT, (WPARAM)font, TRUE);
            return h;
        };
        auto Btn = [&](int id, const wchar_t* t, int x, int y, int w) {
            HWND h = CreateWindowW(L"BUTTON", t,
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                x, y, w, 30, hwnd, (HMENU)(INT_PTR)id, hi, NULL);
            SendMessageW(h, WM_SETFONT, (WPARAM)font, TRUE);
            return h;
        };

        Label(L"Файл:",        15,  23,  45);
        g_editFile = Edit(ID_EDIT_FILE, 65, 20, 330, false);
        Btn(ID_BTN_BROWSE, L"Обзор...", 405, 15, 70);

        Label(L"Размер части:", 15, 58, 90);
        g_editSize = Edit(ID_EDIT_SIZE, 110, 55, 80, false);
        SetWindowTextW(g_editSize, L"1mb");

        Btn(ID_BTN_SPLIT, L"Разрезать",   15, 100, 100);
        Btn(ID_BTN_MERGE, L"Склеить...", 120, 100, 100);
        Btn(ID_BTN_HASH,  L"SHA-256",    225, 50, 100);
        Btn(ID_BTN_CHECK, L"Анализ",     330, 50, 100);
        Btn(ID_BTN_MASK, L"Маскировка", 225, 100, 210);

        Label(L"Хеш:", 15, 145, 40);
        g_editHash = Edit(ID_EDIT_HASH, 60, 142, 415, true);

        g_status = CreateWindowW(L"STATIC", L"Готово.", WS_CHILD | WS_VISIBLE,
                                 15, 175, 460, 50, hwnd, NULL, hi, NULL);
        SendMessageW(g_status, WM_SETFONT, (WPARAM)font, TRUE);
        return 0;
    }
    case WM_COMMAND:
    {
        int id = LOWORD(wp);
        int code = HIWORD(wp);

        if (id == ID_BTN_BROWSE && code == BN_CLICKED)
        {
            wchar_t file[MAX_PATH] = L"";
            if (PickFile(hwnd, file, false))
                SetWindowTextW(g_editFile, file);
        }

        if (id == ID_BTN_SPLIT && code == BN_CLICKED)
        {
            wchar_t file[MAX_PATH];
            GetWindowTextW(g_editFile, file, MAX_PATH);
            wchar_t sizeBuf[64];
            GetWindowTextW(g_editSize, sizeBuf, 64);

            bool ok = false;
            long long partSize = ParseSize(sizeBuf, ok);
            if (!ok || file[0] == L'\0')
            {
                Status(L"Укажите файл и размер (например, 512kb или 1mb).");
                break;
            }

            //std::wstring err;
            std::wstring hexOut, err;
    		if (!HashFile(file, hexOut, err))
    		{
        		Status(err.c_str());
        		return 0;
    		}

    		if (SaveChecksum(file, hexOut))
    		{
        		wchar_t msg[512];
        		SetWindowTextW(g_editHash, hexOut.c_str());
    		    Status(msg);
    		}
    		else
    		{
        		Status(L"Не удалось записать файл контрольной суммы.");
    		}
            
            if (SplitFile(file, partSize, err))
                Status(L"Готово: части сохранены рядом с файлом.");
            else
                Status(err.c_str());
        }

        if (id == ID_BTN_MERGE && code == BN_CLICKED)
		{
    		wchar_t file[MAX_PATH] = L"";
    		wchar_t out[MAX_PATH]  = L"";
    		if (!PickFile(hwnd, file, false)) break;   // выберите часть part000
    		if (!PickFile(hwnd, out, true))  break;    // куда сохранить результат

    		std::wstring err;
    		if (!MergeParts(file, out, err))
    		{
        		Status(err.c_str());
        		break;
    		}

    		std::wstring hex, herr;
    		if (!HashFile(out, hex, herr))
    		{
        		SetWindowTextW(g_editHash, L"");
        		Status(L"Слияние завершено, но хеш не посчитан.");
        		break;
    		}
    		SetWindowTextW(g_editHash, hex.c_str());

    		// Каталог, где лежит выбранная часть — там ищем *.sha256
    		std::wstring dir(file);
    		size_t pos = dir.find_last_of(L"\\/");
    		dir = (pos != std::wstring::npos) ? dir.substr(0, pos) : L".";

    		std::wstring foundName, verr;
    		if (!VerifyAgainstChecksums(dir, hex, foundName, verr))
    		{
        		Status(verr.c_str());
        		break;
    		}

    		wchar_t msg[512];
    		if (!foundName.empty())
        		swprintf(msg, 512, L"Слияние завершено. Сумма совпала с %ls — файл цел.",
                	 foundName.c_str());
    		else
        		swprintf(msg, 512, L"Слияние завершено. Хеш посчитан, но подходящий .sha256 рядом не найден.");
    		Status(msg);
		}
        if (id == ID_BTN_HASH && code == BN_CLICKED)
        {
            wchar_t file[MAX_PATH];
            GetWindowTextW(g_editFile, file, MAX_PATH);
            if (file[0] == L'\0')
            {
                Status(L"Укажите файл для подсчёта хеша.");
                break;
            }

            std::wstring hexOut, err;
    		if (!HashFile(file, hexOut, err))
    		{
        		Status(err.c_str());
        		return 0;
    		}

    		if (SaveChecksum(file, hexOut))
    		{
        		wchar_t msg[512];
        		SetWindowTextW(g_editHash, hexOut.c_str());
        		swprintf(msg, 512, L"SHA-256: %ls\nЗаписано: %ls.sha256",
	                 hexOut.c_str(), file);
    		    Status(msg);
    		}
    		else
    		{
        		Status(L"Не удалось записать файл контрольной суммы.");
    		}
        }
        if (id == ID_BTN_CHECK && code == BN_CLICKED)
		{
    		wchar_t file[MAX_PATH];
    		GetWindowTextW(g_editFile, file, MAX_PATH);

    		if (file[0] == L'\0')
    		{
        		Status(L"Укажите файл для проверки.");
        		return 0;
    		}

    		// 1. Открываем файл
    		HANDLE fileHandle = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    		if (fileHandle == INVALID_HANDLE_VALUE)
    		{
        		wchar_t msg[192];
        		swprintf(msg, 192, L"Не удалось открыть файл, ошибка %lu", GetLastError());
        		Status(msg);
        		return 0; // файл не открыт — дальше не идём
    		}

    		// 2. Получаем размер
    		LARGE_INTEGER liSize;
    		liSize.QuadPart = 0;
    		if (!GetFileSizeEx(fileHandle, &liSize))
    		{
        		wchar_t msg[192];
        		swprintf(msg, 192, L"Ошибка получения размера, ошибка %lu", GetLastError());
        		CloseHandle(fileHandle); // обязательно закрываем перед выходом
        		Status(msg);
        		return 0;
    		}

    		// 3. Читаем первые байты файла (до 16)
    		BYTE header[16] = {0};
    		DWORD want = (liSize.QuadPart < 16) ? (DWORD)liSize.QuadPart : 16;
    		DWORD bytesRead = 0;

    		SetFilePointer(fileHandle, 0, NULL, FILE_BEGIN);
    		if (!ReadFile(fileHandle, header, want, &bytesRead, NULL) || bytesRead < 2)
    		{
        		wchar_t msg[192];
        		swprintf(msg, 192, L"Не удалось прочитать заголовок, ошибка %lu.",
                	 GetLastError());
        		CloseHandle(fileHandle);
        		Status(msg);
        		return 0;
    		}

    		// 4. Ищем совпадение с таблицей сигнатур
    		const wchar_t* found = NULL;
    		for (int i = 0; i < SIG_COUNT && !found; i++)
    		{
        		if (bytesRead >= (DWORD)(g_sigs[i].offset + g_sigs[i].len) &&
            		memcmp(header + g_sigs[i].offset, g_sigs[i].bytes, g_sigs[i].len) == 0)
            	found = g_sigs[i].name;
    		}

    		// 5. Собираем hex-дамп первых байтов — пригодится для неизвестных файлов
    		static const wchar_t* HEXC = L"0123456789ABCDEF";
    		wchar_t hex[64] = L"";
    		int pos = 0;
    		for (DWORD i = 0; i < bytesRead && pos < 60; i++)
    		{
        		hex[pos++] = HEXC[header[i] >> 4];
        		hex[pos++] = HEXC[header[i] & 0x0F];
        		hex[pos++] = L' ';
    		}
    		hex[pos] = L'\0';

    		// 6. Выводим результат
    		wchar_t humanSize[64];
    		FormatSize(liSize.QuadPart, humanSize, sizeof(humanSize) / sizeof(wchar_t));
    		
    		wchar_t msg[512];
    		if (found)                       // ветка 1: сигнатура найдена в таблице
    		{
        		swprintf(msg, 512, L"Файл \"%ls\": %ls (%ls).", file, found, humanSize);
    		}
    		else if (IsLikelyText(header, bytesRead))   // ветка 2: похож на текст
    		{
        		swprintf(msg, 512, L"Файл \"%ls\": обычный текстовый файл (%ls).",
                	 file, humanSize);
    		}
    		else                             // ветка 3: неизвестный бинарный файл
    		{
        		swprintf(msg, 512, L"Файл \"%ls\": формат не определён. Первые байты: %ls (%ls).",
                	 file, hex, humanSize);
    		}
    		Status(msg);

    		// 7. Закрываем — файл больше не нужен
    		CloseHandle(fileHandle);
		}
		
		if (id == ID_BTN_MASK && code == BN_CLICKED)
		{
			wchar_t file[MAX_PATH];
    		GetWindowTextW(g_editFile, file, MAX_PATH);

    		if (file[0] == L'\0')
    		{
        		Status(L"Укажите файл для маскировки.");
        		return 0;
    		}
    		
    		// 1. Открываем файл
    		HANDLE fileHandle = CreateFileW(file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    		if (fileHandle == INVALID_HANDLE_VALUE)
    		{
        		wchar_t msg[192];
        		swprintf(msg, 192, L"Не удалось открыть файл, ошибка %lu", GetLastError());
        		Status(msg);
        		return 0; // файл не открыт — дальше не идём
    		}

    		// 2. Получаем размер
    		LARGE_INTEGER liSize;
    		liSize.QuadPart = 0;
    		if (!GetFileSizeEx(fileHandle, &liSize))
    		{
        		wchar_t msg[192];
        		swprintf(msg, 192, L"Ошибка получения размера, ошибка %lu", GetLastError());
        		CloseHandle(fileHandle); // обязательно закрываем перед выходом
        		Status(msg);
        		return 0;
    		}
    		
    		// 3. Читаем первые 2 байта файла
    		BYTE header[2] = {0};
    		DWORD want = (liSize.QuadPart < 2) ? (DWORD)liSize.QuadPart : 2;
    		DWORD bytesRead = 0;
			
    		SetFilePointer(fileHandle, 0, NULL, FILE_BEGIN);
    		if (!ReadFile(fileHandle, header, want, &bytesRead, NULL) || bytesRead < 2)
    		{
    			wchar_t msg[192];
        		swprintf(msg, 192, L"Не удалось прочитать заголовок, ошибка %lu.",
                	 GetLastError());
        		CloseHandle(fileHandle);
        		Status(msg);
        		return 0;
    		}
    		
    		//Маскируем PE-сигнатуру
    		if (header[0] == PE_SIGNATURE[0] && header[1] == PE_SIGNATURE[1])
			{
    			LARGE_INTEGER zero = {};

    			if (!SetFilePointerEx(fileHandle, zero, nullptr, FILE_BEGIN))
    			{
        			Status(L"Не удалось перейти к началу файла.");
        			CloseHandle(fileHandle);
        			return 0;
    			}

    			DWORD bytesWritten = 0;
    			if (!WriteFile(fileHandle, MASK_SIGNATURE, 2, &bytesWritten, nullptr) ||
        			bytesWritten != 2)
    			{
        			Status(L"Не удалось записать сигнатуру.");
        			CloseHandle(fileHandle);
        			return 0;
    			}
    			
    			CloseHandle(fileHandle);
    			
				/*std::wstring oldPath = file;
				std::wstring newPath = oldPath;

				size_t slash = newPath.find_last_of(L"\\/");
				size_t dot = newPath.find_last_of(L'.');

				// Точку считаем расширением, только если она находится после последнего разделителя
				if (dot != std::wstring::npos &&
    				(slash == std::wstring::npos || dot > slash))
				{
    				newPath.replace(dot, std::wstring::npos, L".MF");
				}
				else
				{
    				newPath += L".MF";
				}

				CloseHandle(fileHandle); // Закройте файл до переименования

				if (!MoveFileW(oldPath.c_str(), newPath.c_str()))
				{
    				wchar_t msg[192];
    				swprintf(msg, 192, L"Не удалось переименовать файл, ошибка %lu.", GetLastError());
    				Status(msg);
    				return 0;
				}*/
				Status(L"Сигнатура записана.");
    			return 0;
			}
			else if (header[0] == MASK_SIGNATURE[0] & header[1] == MASK_SIGNATURE[1])
			{				
    			LARGE_INTEGER zero = {};

    			if (!SetFilePointerEx(fileHandle, zero, nullptr, FILE_BEGIN))
    			{
        			Status(L"Не удалось перейти к началу файла.");
        			CloseHandle(fileHandle);
        			return 0;
    			}

    			DWORD bytesWritten = 0;
    			if (!WriteFile(fileHandle, PE_SIGNATURE, 2, &bytesWritten, nullptr) ||
        			bytesWritten != 2)
    			{
        			Status(L"Не удалось записать сигнатуру.");
        			CloseHandle(fileHandle);
        			return 0;
    			}
    			
				std::wstring oldPath = file;
				std::wstring newPath = oldPath;

				size_t slash = newPath.find_last_of(L"\\/");
				size_t dot = newPath.find_last_of(L'.');

				// Точку считаем расширением, только если она находится после последнего разделителя
				if (dot != std::wstring::npos &&
    				(slash == std::wstring::npos || dot > slash))
				{
    				newPath.replace(dot, std::wstring::npos, L".EXE");
				}
				else
				{
    				newPath += L".EXE";
				}

				CloseHandle(fileHandle); // Закройте файл до переименования

				if (!MoveFileW(oldPath.c_str(), newPath.c_str()))
				{
    				wchar_t msg[192];
    				swprintf(msg, 192, L"Не удалось переименовать файл, ошибка %lu.", GetLastError());
    				Status(msg);
    				return 0;
				}
				Status(L"Сигнатура восстановлена, расширение изменено на .EXE.");
    			return 0;
			}
		}
        return 0;
    }    
       
	case WM_CTLCOLORSTATIC:
        // фон статических контролов делаем как у окна — белым
        SetBkMode((HDC)wp, TRANSPARENT);
        return (LRESULT)GetStockObject(WHITE_BRUSH);

    
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = hInst;
    wc.hCursor       = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = CLASS_NAME;
    wc.hIcon         = LoadIconW(hInst, MAKEINTRESOURCEW(1));	
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowW(CLASS_NAME,
                              L"FileTool — разрезание, склейка, SHA-256",
                              WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                              CW_USEDEFAULT, CW_USEDEFAULT, 500, 260,
                              NULL, NULL, hInst, NULL);
    ShowWindow(hwnd, nCmdShow);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
