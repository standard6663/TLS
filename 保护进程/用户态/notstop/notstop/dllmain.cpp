#include <Windows.h>
#include "pch.h"
#include <TlHelp32.h>
#include "D:\minhook-master\hook\notstop\notstop\notstop\MinHook.h"
#include <ntstatus.h>
#include <winternl.h>
#ifndef _countof
#define _countof(array) (sizeof(array) / sizeof(array[0]))
#endif

typedef HANDLE(WINAPI* OldOpenProcess)(DWORD, BOOL, DWORD);
typedef BOOL(WINAPI* OldTerminateProcess)(HANDLE, UINT);
typedef NTSTATUS(WINAPI* NtTerminateProcess_t)(HANDLE, NTSTATUS);
typedef VOID(WINAPI* ExitProcess_t)(UINT);
ExitProcess_t pOriginalExitProcess = NULL;
OldOpenProcess pOldOpenProcess = NULL;
OldTerminateProcess pOldTerminateProcess = NULL;
NtTerminateProcess_t pOriginalNtTerminateProcess = NULL;

#pragma comment(lib, "libMinHook.x64.lib")
struct ProcessData
{
    DWORD ProcessId;
}ProcessData;

DWORD GetTargetProcessId() {
    TCHAR ProcessCmpName[] = TEXT("notepad.exe");
    PROCESSENTRY32 ProcessEntry = { sizeof(PROCESSENTRY32) };
    HANDLE handle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (handle == INVALID_HANDLE_VALUE) {
        MessageBox(NULL, L"进程枚举失败", L"进程枚举失败", MB_OK);
        return 1;
    }
    BOOL ProcessBool = Process32First(handle, &ProcessEntry);
    while (ProcessBool) {
        if (CompareString(GetThreadLocale(), LINGUISTIC_IGNORECASE, ProcessEntry.szExeFile, _countof(ProcessCmpName) - 1, ProcessCmpName, _countof(ProcessCmpName) - 1) - 2 == 0) {
            //return ProcessEntry.th32ProcessID;
            ProcessData.ProcessId = ProcessEntry.th32ProcessID;
            //MessageBox(NULL,);
        }
        ProcessBool = Process32Next(handle, &ProcessEntry);
    }
    return 2;
}

HANDLE WINAPI hOpenProcess(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId) {
    MessageBox(NULL, L"aaaa", L"aaaa", MB_OK);
    if (dwProcessId == ProcessData.ProcessId) {
        dwDesiredAccess &= ~PROCESS_TERMINATE;
        SetLastError(5);
        return NULL;
    }
    return pOldOpenProcess(dwDesiredAccess, bInheritHandle, dwProcessId);
}

BOOL WINAPI hTerminateProcess(HANDLE hProcess, UINT uExitCode) {
    //DWORD dwProcessId = GetProcessId(hProcess);
    //if (dwProcessId == ProcessData.ProcessId) {
    MessageBox(NULL, L"2222", L"2222", MB_OK);
    SetLastError(ERROR_ACCESS_DENIED);
    return FALSE;
    //}
    return pOldTerminateProcess(hProcess, uExitCode);
}

NTSTATUS WINAPI MyNtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus) {
    DWORD dwProcessId = GetProcessId(ProcessHandle);

    // 检查是否是我们要保护的目标进程
    //if (dwProcessId == 1234) { // 假设 1234 是我们要保护的进程ID
    MessageBox(NULL, L"阻止终止目标进程", L"钩子", MB_OK);
    return STATUS_ACCESS_DENIED; // 拒绝终止
    //}

    // 调用原始的 NtTerminateProcess
    return pOriginalNtTerminateProcess(ProcessHandle, ExitStatus);
}





VOID WINAPI MyExitProcess(UINT uExitCode) {
    MessageBox(NULL, L"阻止进程退出", L"拦截器", MB_OK);
    // 不调用原始的 ExitProcess，从而阻止退出
}
LRESULT CALLBACK MyWndProc(HWND hWnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    if (uMsg == WM_CLOSE) {
        MessageBox(NULL, L"阻止窗口关闭", L"拦截器", MB_OK);
        return 0; // 返回0以阻止关闭
    }
    // 调用原始窗口过程
    return CallWindowProc((WNDPROC)GetWindowLongPtr(hWnd, GWLP_USERDATA), hWnd, uMsg, wParam, lParam);
}
void HookNotepadWindow() {
    HWND hWnd = FindWindow(L"Notepad", NULL);
    if (hWnd == NULL) {
        MessageBox(NULL, L"找不到记事本窗口", L"错误", MB_OK);
        return;
    }

    // 将自定义的窗口过程替换掉原始的窗口过程
    SetWindowLongPtr(hWnd, GWLP_USERDATA, GetWindowLongPtr(hWnd, GWLP_WNDPROC));
    SetWindowLongPtr(hWnd, GWLP_WNDPROC, (LONG_PTR)MyWndProc);
}










void SetHook()
{
    MessageBoxA(NULL, "Hook start!", "Info", MB_OK);
    if (GetTargetProcessId() == 0) {
        MessageBox(NULL, L"ERROR", L"ERROR", MB_OK);
    }
    else {
        wchar_t buffer[256];

        // 将 ProcessData.ProcessId 转换为字符串
        wsprintf(buffer, L"进程ID: %u", (unsigned int)ProcessData.ProcessId);

        // 显示包含PID的消息框
        MessageBox(NULL, buffer, L"进程ID", MB_OK);

    }
    if (MH_Initialize() == MH_OK)
    {

        FARPROC procAddress1 = GetProcAddress(GetModuleHandle(TEXT("Kernel32.dll")), "OpenProcess");
        FARPROC procAddress2 = GetProcAddress(GetModuleHandle(TEXT("Kernel32.dll")), "TerminateProcess");
        FARPROC procAddress3 = GetProcAddress(GetModuleHandle(TEXT("Ntdll.dll")), "NtTerminateProcess");
        FARPROC procAddress4 = GetProcAddress(GetModuleHandle(TEXT("Kernel32.dll")), "ExitProcess");

        if (procAddress4 != NULL)
        {
            // 创建钩子

            if (MH_CreateHook(
                procAddress4,
                &MyExitProcess,
                (LPVOID*)&pOriginalExitProcess
            ) == MH_OK)
            {
                // 启用钩子
                if (MH_EnableHook(procAddress4) == MH_OK)
                {
                }
                else
                {
                    MessageBox(NULL, L"3333", L"3333", MB_OK);
                }
            }
            else
            {
                MessageBox(NULL, L"4444", L"4444", MB_OK);
            }
        }
        else
        {
            MessageBox(NULL, L"5555", L"5555", MB_OK);
        }
        /*
        if (procAddress1 != NULL)
        {
            // 创建钩子

            if (MH_CreateHook(
                procAddress1,
                &hOpenProcess,
                (LPVOID*)&pOldOpenProcess
            ) == MH_OK)
            {
                // 启用钩子
                if (MH_EnableHook(procAddress1) == MH_OK)
                {
                }
                else
                {
                    MessageBox(NULL, L"3333", L"3333", MB_OK);
                }
            }
            else
            {
                MessageBox(NULL, L"4444", L"4444", MB_OK);
            }
        }
        else
        {
            MessageBox(NULL, L"5555", L"5555", MB_OK);
        }
        */
        if (procAddress2 != NULL)
        {
            // 创建钩子

            if (MH_CreateHook(
                procAddress2,
                &hTerminateProcess,
                (LPVOID*)&pOldTerminateProcess
            ) == MH_OK)
            {
                // 启用钩子
                if (MH_EnableHook(procAddress2) == MH_OK)
                {
                }
                else
                {
                    MessageBox(NULL, L"6666", L"6666", MB_OK);
                }
            }
            else
            {
                MessageBox(NULL, L"7777", L"7777", MB_OK);
            }
        }
        else
        {
            MessageBox(NULL, L"8888", L"8888", MB_OK);
        }
        if (procAddress3 != NULL)
        {
            // 创建钩子

            if (MH_CreateHook(
                procAddress3,
                &MyNtTerminateProcess,
                (LPVOID*)&pOriginalNtTerminateProcess
            ) == MH_OK)
            {
                // 启用钩子
                if (MH_EnableHook(procAddress3) == MH_OK)
                {
                }
                else
                {
                    MessageBox(NULL, L"6666", L"6666", MB_OK);
                }
            }
            else
            {
                MessageBox(NULL, L"7777", L"7777", MB_OK);
            }
        }
        else
        {
            MessageBox(NULL, L"8888", L"8888", MB_OK);
        }
    }
    else
    {
        MessageBox(NULL, L"9999", L"9999", MB_OK);
    }

}


void UnHook()
{
    // 获取 AcquireCredentialsHandleA 函数的地址
    FARPROC procAddress1 = GetProcAddress(GetModuleHandle(TEXT("Kernel32.dll")), "OpenProcess");
    if (procAddress1 != NULL)
    {
        if (MH_DisableHook(procAddress1) == MH_OK)
        {
            MH_Uninitialize();
        }
    }
    FARPROC procAddress2 = GetProcAddress(GetModuleHandle(TEXT("Kernel32.dll")), "TerminateProcess");
    if (procAddress2 != NULL)
    {
        if (MH_DisableHook(procAddress2) == MH_OK)
        {
            MH_Uninitialize();
        }
    }

    FARPROC procAddress3 = GetProcAddress(GetModuleHandle(TEXT("Ntdll.dll")), "NtTerminateProcess");
    if (procAddress3 != NULL)
    {
        if (MH_DisableHook(procAddress3) == MH_OK)
        {
            MH_Uninitialize();
        }
    }

    FARPROC procAddress4 = GetProcAddress(GetModuleHandle(TEXT("Kernel32.dll")), "ExitProcess");
    if (procAddress4 != NULL)
    {
        if (MH_DisableHook(procAddress4) == MH_OK)
        {
            MH_Uninitialize();
        }
    }
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD  ul_reason_for_call, LPVOID lpReserved)
{
    HANDLE hThread;
    DWORD dwThread;
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
        SetHook();
        HookNotepadWindow();
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}
