#define _CRT_SECURE_NO_WARNINGS
#include <iostream>
#include <filesystem>
#include <string>
#include <vector>
#include <chrono>
#include <thread>
#include <atomic>
#include <mutex>
#include <queue>
#include <condition_variable>
#include <algorithm>
#include <windows.h>
#include <tchar.h>
#include <sstream>
#include <cstdlib>
#include <fstream>

namespace fs = std::filesystem;

class LnkFileFinder {
private:
    std::atomic<int> filesFound{ 0 };
    std::atomic<int> filesProcessed{ 0 };
    std::atomic<int> suspiciousFiles{ 0 };
    std::atomic<bool> stopSearch{ false };
    std::atomic<bool> searchComplete{ false };
    std::mutex outputMutex;
    std::vector<std::thread> searchThreads;
    std::queue<fs::path> directoriesToSearch;
    std::mutex queueMutex;
    std::condition_variable queueCV;
    int maxThreads;
    int activeWorkers{ 0 };
    std::mutex activeWorkersMutex;
    bool searchAllDrives{ false };
    std::wstring lecmdPath;
    std::atomic<bool> processWithLecmd{ false };
    std::atomic<bool> detectMalware{ false };
    std::queue<std::wstring> lnkQueue;
    std::mutex lnkQueueMutex;
    std::condition_variable lnkQueueCV;
    std::thread processingThread;
    std::atomic<bool> stopProcessing{ false };

    // Timeout control
    std::atomic<std::chrono::steady_clock::time_point> lastActivity{ std::chrono::steady_clock::now() };

public:
    LnkFileFinder(int threads = std::thread::hardware_concurrency())
        : maxThreads(threads > 0 ? threads : 4) {
        findLecmdExecutable();
    }

    ~LnkFileFinder() {
        stopSearch = true;
        searchComplete = true;
        stopProcessing = true;
        queueCV.notify_all();
        lnkQueueCV.notify_all();

        for (auto& thread : searchThreads) {
            if (thread.joinable()) thread.join();
        }
        if (processingThread.joinable()) processingThread.join();
    }

    void setSearchAllDrives(bool allDrives) { searchAllDrives = allDrives; }
    void setProcessWithLecmd(bool process) { processWithLecmd = process; }
    void setDetectMalware(bool detect) { detectMalware = detect; }

    void findLecmdExecutable() {
        std::vector<std::wstring> possiblePaths = {
            L"LECmd.exe",
            std::wstring(_wgetenv(L"USERPROFILE")) + L"\\Downloads\\LECmd.exe",
            std::wstring(_wgetenv(L"USERPROFILE")) + L"\\Desktop\\LECmd.exe",
            L"LECmd.exe"
        };

        for (const auto& path : possiblePaths) {
            if (fs::exists(path) && fs::is_regular_file(path)) {
                lecmdPath = path;
                std::wcerr << L"[INFO] Found LECmd.exe at: " << lecmdPath << std::endl;
                return;
            }
        }

        std::wcerr << L"[WARNING] LECmd.exe not found. Will output .lnk paths only." << std::endl;
        lecmdPath.clear();
    }

    void addToProcessingQueue(const std::wstring& lnkPath) {
        if (processWithLecmd) {
            std::lock_guard<std::mutex> lock(lnkQueueMutex);
            lnkQueue.push(lnkPath);
            lnkQueueCV.notify_one();
        }
    }

    void processingWorker() {
        while (!stopProcessing) {
            std::wstring lnkPath;
            {
                std::unique_lock<std::mutex> lock(lnkQueueMutex);
                lnkQueueCV.wait(lock, [this]() { return stopProcessing || !lnkQueue.empty(); });

                if (stopProcessing && lnkQueue.empty()) break;
                if (!lnkQueue.empty()) {
                    lnkPath = lnkQueue.front();
                    lnkQueue.pop();
                }
            }
            if (!lnkPath.empty()) processLnkFile(lnkPath);
        }
    }

    void processLnkFile(const std::wstring& lnkPath) {
        // Your original function (unchanged)
        if (lecmdPath.empty()) return;

        std::wstring tempFile = std::wstring(_wgetenv(L"TEMP")) + L"\\lecmd_output_" +
            std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(filesProcessed) + L".txt";

        try {
            std::wstring command = L"\"" + lecmdPath + L"\" -f \"" + lnkPath + L"\" > \"" + tempFile + L"\" 2>&1";

            STARTUPINFO si = { sizeof(si) };
            PROCESS_INFORMATION pi = { 0 };
            si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_HIDE;

            if (CreateProcess(NULL, const_cast<LPWSTR>(command.c_str()), NULL, NULL, FALSE,
                CREATE_NO_WINDOW | CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi)) {

                WaitForSingleObject(pi.hProcess, 5000);
                CloseHandle(pi.hProcess);
                CloseHandle(pi.hThread);

                if (fs::exists(tempFile)) {
                    std::ifstream file(tempFile);
                    if (file.is_open()) {
                        std::string line, targetPath;
                        while (std::getline(file, line)) {
                            if (line.find("Target:") != std::string::npos) {
                                size_t pos = line.find("Target:") + 7;
                                targetPath = line.substr(pos);
                                targetPath.erase(0, targetPath.find_first_not_of(" \t"));
                                targetPath.erase(targetPath.find_last_not_of(" \t\r\n") + 1);
                                break;
                            }
                        }
                        file.close();

                        if (detectMalware && !targetPath.empty()) {
                            std::string lower = targetPath;
                            std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
                            if (lower.find("cmd.exe") != std::string::npos ||
                                lower.find("powershell.exe") != std::string::npos ||
                                lower.find("powershell_ise.exe") != std::string::npos) {

                                suspiciousFiles++;

                                std::lock_guard<std::mutex> lock(outputMutex);
                                std::wcout << L"\n" << std::wstring(80, L'!') << std::endl;
                                std::wcout << L"[MALWARE DETECTED]" << std::endl;
                                std::wcout << L"LNK File: " << lnkPath << std::endl;
                                std::wcout << L"Target: " << std::wstring(targetPath.begin(), targetPath.end()) << std::endl;
                                std::wcout << std::wstring(80, L'!') << std::endl;
                            }
                        }
                    }
                    fs::remove(tempFile);
                }
                filesProcessed++;
            }
        }
        catch (...) {}
    }

    void addDirectoryToQueue(const fs::path& dir) {
        std::lock_guard<std::mutex> lock(queueMutex);
        directoriesToSearch.push(dir);
        queueCV.notify_one();
    }

    void searchWorker() {
        {
            std::lock_guard<std::mutex> lock(activeWorkersMutex);
            activeWorkers++;
        }

        while (!stopSearch) {
            fs::path currentDir;
            {
                std::unique_lock<std::mutex> lock(queueMutex);
                queueCV.wait(lock, [this]() { return stopSearch || !directoriesToSearch.empty(); });

                if (stopSearch && directoriesToSearch.empty()) break;
                if (!directoriesToSearch.empty()) {
                    currentDir = directoriesToSearch.front();
                    directoriesToSearch.pop();
                }
            }
            if (!currentDir.empty()) searchDirectory(currentDir);
        }

        {
            std::lock_guard<std::mutex> lock(activeWorkersMutex);
            activeWorkers--;
            if (activeWorkers == 0) {
                searchComplete = true;
                queueCV.notify_all();
            }
        }
    }

    void searchDirectory(const fs::path& directory) {
        try {
            for (const auto& entry : fs::directory_iterator(directory, fs::directory_options::skip_permission_denied)) {
                if (stopSearch) return;

                try {
                    if (entry.is_directory()) {
                        std::wstring dirName = entry.path().filename().wstring();
                        if (dirName == L"$Recycle.Bin" || dirName == L"System Volume Information" ||
                            dirName == L"Config.Msi" || dirName == L"Recovery" || dirName == L"Windows.old") {
                            continue;
                        }
                        addDirectoryToQueue(entry.path());
                    }
                    else if (entry.is_regular_file()) {
                        std::wstring extension = entry.path().extension().wstring();
                        for (auto& c : extension) c = towlower(c);

                        if (extension == L".lnk") {
                            filesFound++;
                            lastActivity = std::chrono::steady_clock::now();   // ← Important

                            std::wstring path = entry.path().wstring();

                            std::lock_guard<std::mutex> lock(outputMutex);

                            if (processWithLecmd && !lecmdPath.empty()) {
                                addToProcessingQueue(path);
                                if (!detectMalware) std::wcout << L"[FOUND] " << path << std::endl;
                            }
                            else {
                                std::wcout << path << std::endl;
                            }

                            if (filesFound % 100 == 0) {
                                std::wcerr << L"[STATUS] Found " << filesFound << L" .lnk files..." << std::endl;
                            }
                        }
                    }
                }
                catch (...) { continue; }
            }
        }
        catch (...) {}
    }

    // ==================== WATCHDOG THREAD ====================
    void watchdogThread() {
        while (!stopSearch) {
            std::this_thread::sleep_for(std::chrono::seconds(10));
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - lastActivity.load()).count();

            if (filesFound > 50 && elapsed > 30) {
                std::lock_guard<std::mutex> lock(outputMutex);
                std::wcerr << L"\n[TIMEOUT] No new .lnk files for 30 seconds. Finishing scan...\n";
                stopSearch = true;
                queueCV.notify_all();
                break;
            }
        }
    }

    std::vector<std::wstring> getAllDrives() { /* your original function */
        std::vector<std::wstring> drives;
        DWORD driveMask = GetLogicalDrives();
        for (wchar_t drive = L'A'; drive <= L'Z'; ++drive) {
            if (driveMask & 1) {
                std::wstring drivePath = std::wstring(1, drive) + L":\\";
                UINT type = GetDriveType(drivePath.c_str());
                if (type == DRIVE_FIXED || type == DRIVE_REMOVABLE || type == DRIVE_REMOTE) {
                    drives.push_back(drivePath);
                }
            }
            driveMask >>= 1;
        }
        return drives;
    }

    void findAllLnkFiles(const std::wstring& startPath = L"C:\\") {
        auto startTime = std::chrono::high_resolution_clock::now();
        lastActivity = std::chrono::steady_clock::now();

        std::wcerr << L"[INFO] Searching for .lnk files..." << std::endl;

        if (processWithLecmd && !lecmdPath.empty()) {
            processingThread = std::thread(&LnkFileFinder::processingWorker, this);
        }

        // Start search threads
        for (int i = 0; i < maxThreads; ++i) {
            searchThreads.emplace_back(&LnkFileFinder::searchWorker, this);
        }

        // Start watchdog
        std::thread watchdog(&LnkFileFinder::watchdogThread, this);

        // Start directories (your original code)
        if (searchAllDrives) {
            std::vector<std::wstring> drives = getAllDrives();
            for (const auto& drive : drives) addDirectoryToQueue(drive);
        }
        else {
            addDirectoryToQueue(startPath);
        }

        // Add common paths
        std::vector<std::wstring> commonPaths = { /* your original list */
            L"C:\\Users", L"C:\\ProgramData\\Microsoft\\Windows\\Start Menu",
            L"C:\\Users\\" + std::wstring(_wgetenv(L"USERNAME")) + L"\\Desktop",
            L"C:\\Windows\\System32"
        };
        for (const auto& p : commonPaths) {
            if (fs::exists(p)) addDirectoryToQueue(p);
        }

        // Wait logic
        {
            std::unique_lock<std::mutex> lock(queueMutex);
            queueCV.wait(lock, [this]() {
                return stopSearch || searchComplete;
                });
        }

        stopSearch = true;
        queueCV.notify_all();

        for (auto& thread : searchThreads) if (thread.joinable()) thread.join();
        if (watchdog.joinable()) watchdog.join();

        // Processing wait (your original)
        if (processWithLecmd && !lecmdPath.empty()) {
            std::wcerr << L"[INFO] Waiting for processing to complete..." << std::endl;
            while (!lnkQueue.empty()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
            }
            stopProcessing = true;
            lnkQueueCV.notify_all();
            if (processingThread.joinable()) processingThread.join();
        }

        auto endTime = std::chrono::high_resolution_clock::now();
        auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(endTime - startTime);

        std::wcerr << L"\n" << std::wstring(60, L'=') << std::endl;
        std::wcerr << L"SEARCH SUMMARY" << std::endl;
        std::wcerr << std::wstring(60, L'=') << std::endl;
        std::wcerr << L"Total .lnk files found: " << filesFound << std::endl;
        if (processWithLecmd) std::wcerr << L"Files processed: " << filesProcessed << std::endl;
        if (detectMalware) std::wcerr << L"Suspicious files: " << suspiciousFiles << std::endl;
        std::wcerr << L"Duration: " << duration.count() / 1000.0 << L" seconds" << std::endl;
        std::wcerr << std::wstring(60, L'=') << std::endl;
    }
};

// Rest of your main() remains the same
// Signal handler, printUsage, wmain ... (unchanged)
std::atomic<bool> g_stopSignal{ false };
BOOL WINAPI ConsoleHandler(DWORD signal) {
    if (signal == CTRL_C_EVENT) { g_stopSignal = true; return TRUE; }
    return FALSE;
}

// ... (keep your printUsage and wmain as they are)

void printUsage(const std::wstring& programName) {
    std::wcerr << L"LNK File Finder with Malware Detection" << std::endl;
    std::wcerr << L"Version: 4.0 - Malware Scanner" << std::endl;
    std::wcerr << std::endl;
    std::wcerr << L"Usage:" << std::endl;
    std::wcerr << L"  " << programName << L" -all [-process] [-malware]" << std::endl;
    std::wcerr << L"      Search all drives, optional processing & malware detection" << std::endl;
    std::wcerr << std::endl;
    std::wcerr << L"  " << programName << L" -path <directory> [-process] [-malware]" << std::endl;
    std::wcerr << L"      Search specific directory, optional processing & malware detection" << std::endl;
    std::wcerr << std::endl;
    std::wcerr << L"  " << programName << L" [-process] [-malware]" << std::endl;
    std::wcerr << L"      Search C:\\ drive, optional processing & malware detection" << std::endl;
    std::wcerr << std::endl;
    std::wcerr << L"Options:" << std::endl;
    std::wcerr << L"  -process     Process .lnk files with LECmd.exe" << std::endl;
    std::wcerr << L"  -malware     Detect malicious shortcuts (cmd.exe/powershell.exe)" << std::endl;
    std::wcerr << L"  -help        Show this help message" << std::endl;
    std::wcerr << std::endl;
    std::wcerr << L"Examples:" << std::endl;
    std::wcerr << L"  " << programName << L" -all -process -malware" << std::endl;
    std::wcerr << L"      Search all drives, process files, detect malware" << std::endl;
    std::wcerr << L"  " << programName << L" -path \"C:\\Users\" -malware" << std::endl;
    std::wcerr << L"      Search Users folder for malicious shortcuts" << std::endl;
    std::wcerr << L"  " << programName << L" -all > all_lnk.txt" << std::endl;
    std::wcerr << L"      Search all drives, save paths to file" << std::endl;
}

int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    std::ios_base::sync_with_stdio(false);
    std::wcout.imbue(std::locale(""));
    std::wcerr.imbue(std::locale(""));

    SetConsoleCtrlHandler(ConsoleHandler, TRUE);

    // Parse arguments
    bool searchAllDrives = false;
    bool processWithLecmd = false;
    bool detectMalware = false;
    std::wstring searchPath = L"C:\\";
    std::wstring programName = fs::path(argv[0]).filename().wstring();

    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];

        if (arg == L"-all") {
            searchAllDrives = true;
        }
        else if (arg == L"-path") {
            if (i + 1 < argc) {
                searchPath = argv[++i];
                if (searchPath.length() == 2 && searchPath[1] == L':') {
                    searchPath += L"\\";
                }
            }
            else {
                std::wcerr << L"[ERROR] -path requires a directory path" << std::endl;
                printUsage(programName);
                return 1;
            }
        }
        else if (arg == L"-process") {
            processWithLecmd = true;
        }
        else if (arg == L"-malware") {
            detectMalware = true;
        }
        else if (arg == L"-help") {
            printUsage(programName);
            return 0;
        }
        else if (arg[0] == L'-') {
            std::wcerr << L"[ERROR] Unknown option: " << arg << std::endl;
            printUsage(programName);
            return 1;
        }
        else {
            searchPath = arg;
            if (searchPath.length() == 2 && searchPath[1] == L':') {
                searchPath += L"\\";
            }
        }
    }

    // Enable malware detection automatically if processing
    if (processWithLecmd && !detectMalware) {
        detectMalware = true;
        std::wcerr << L"[INFO] Malware detection auto-enabled with -process flag" << std::endl;
    }

    // Banner
    std::wcerr << L"══════════════════════════════════════════════════" << std::endl;
    std::wcerr << L"  LNK Malware Scanner v1.0" << std::endl;
    std::wcerr << L"  wining duel time its not about your knowledge its about your automation tool" << std::endl;
    std::wcerr << L"══════════════════════════════════════════════════" << std::endl;

    try {
        LnkFileFinder finder;
        finder.setSearchAllDrives(searchAllDrives);
        finder.setProcessWithLecmd(processWithLecmd);
        finder.setDetectMalware(detectMalware);

        std::thread searchThread([&finder, &searchPath, &searchAllDrives]() {
            if (searchAllDrives) {
                finder.findAllLnkFiles();
            }
            else {
                finder.findAllLnkFiles(searchPath);
            }
            });

        while (!g_stopSignal && searchThread.joinable()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }

        if (g_stopSignal) {
            std::wcerr << L"\n[INFO] Search interrupted by user." << std::endl;
        }

        if (searchThread.joinable()) {
            searchThread.join();
        }
    }
    catch (const std::exception& e) {
        std::wcerr << L"[ERROR] " << e.what() << std::endl;
        return 1;
    }
    catch (...) {
        std::wcerr << L"[ERROR] Unknown error" << std::endl;
        return 1;
    }

    return 0;
}
