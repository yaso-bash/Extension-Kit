#pragma once
#include <windows.h>

/* ---- Helpers ---- */
#define intAlloc(size) KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, size)
#define intFree(addr)  KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, addr)

/* ---- MSVCRT ---- */
WINBASEAPI void  __cdecl MSVCRT$memset(void*, int, size_t);
WINBASEAPI void* __cdecl MSVCRT$memcpy(void*, const void*, size_t);
#define memset MSVCRT$memset
#define memcpy MSVCRT$memcpy

/* ---- KERNEL32 ---- */
DECLSPEC_IMPORT HANDLE WINAPI KERNEL32$GetProcessHeap(void);
DECLSPEC_IMPORT void*  WINAPI KERNEL32$HeapAlloc(HANDLE, DWORD, SIZE_T);
DECLSPEC_IMPORT BOOL   WINAPI KERNEL32$HeapFree(HANDLE, DWORD, PVOID);
DECLSPEC_IMPORT int    WINAPI KERNEL32$MultiByteToWideChar(UINT, DWORD, LPCCH, int, LPWSTR, int);
DECLSPEC_IMPORT int    WINAPI KERNEL32$WideCharToMultiByte(UINT, DWORD, LPCWCH, int, LPSTR, int, LPCCH, LPBOOL);

/* ---- OLEAUT32 ---- */
DECLSPEC_IMPORT SAFEARRAY* WINAPI OLEAUT32$SafeArrayCreate(VARTYPE, UINT, SAFEARRAYBOUND*);
DECLSPEC_IMPORT SAFEARRAY* WINAPI OLEAUT32$SafeArrayCreateVector(VARTYPE, LONG, ULONG);
DECLSPEC_IMPORT HRESULT    WINAPI OLEAUT32$SafeArrayAccessData(SAFEARRAY*, void HUGEP**);
DECLSPEC_IMPORT HRESULT    WINAPI OLEAUT32$SafeArrayUnaccessData(SAFEARRAY*);
DECLSPEC_IMPORT HRESULT    WINAPI OLEAUT32$SafeArrayPutElement(SAFEARRAY*, LONG*, void*);
DECLSPEC_IMPORT HRESULT    WINAPI OLEAUT32$SafeArrayDestroy(SAFEARRAY*);
DECLSPEC_IMPORT HRESULT    WINAPI OLEAUT32$VariantClear(VARIANTARG*);
DECLSPEC_IMPORT BSTR       WINAPI OLEAUT32$SysAllocString(const OLECHAR*);
DECLSPEC_IMPORT void       WINAPI OLEAUT32$SysFreeString(BSTR);
DECLSPEC_IMPORT UINT       WINAPI OLEAUT32$SysStringLen(BSTR);

/* ---- MSCOREE ---- */
DECLSPEC_IMPORT HRESULT WINAPI MSCOREE$CLRCreateInstance(REFCLSID, REFIID, LPVOID*);

/* ---- CLR GUIDs ---- */
static GUID xCLSID_CLRMetaHost = {
    0x9280188d, 0xe8e, 0x4867, {0xb3, 0xc, 0x7f, 0xa8, 0x38, 0x84, 0xe8, 0xde}};

static GUID xIID_ICLRMetaHost = {
    0xD332DB9E, 0xB9B3, 0x4125, {0x82, 0x07, 0xA1, 0x48, 0x84, 0xF5, 0x32, 0x16}};

static GUID xIID_ICLRRuntimeInfo = {
    0xBD39D1D2, 0xBA2F, 0x486a, {0x89, 0xB0, 0xB4, 0xB0, 0xCB, 0x46, 0x68, 0x91}};

static GUID xCLSID_CorRuntimeHost = {
    0xcb2f6723, 0xab3a, 0x11d2, {0x9c, 0x40, 0x00, 0xc0, 0x4f, 0xa3, 0x0a, 0x3e}};

static GUID xIID_ICorRuntimeHost = {
    0xcb2f6722, 0xab3a, 0x11d2, {0x9c, 0x40, 0x00, 0xc0, 0x4f, 0xa3, 0x0a, 0x3e}};

static GUID xIID_AppDomain = {
    0x05F696DC, 0x2B29, 0x3663, {0xAD, 0x8B, 0xC4, 0x38, 0x9C, 0xF2, 0xA7, 0x13}};

/* ---- Forward declarations ---- */
typedef struct _ICLRMetaHost    ICLRMetaHost;
typedef struct _ICLRRuntimeInfo ICLRRuntimeInfo;
typedef struct _ICorRuntimeHost ICorRuntimeHost;
typedef struct _AppDomain       IAppDomain;
typedef struct _Assembly        IAssembly;
typedef struct _Type            IType;
typedef struct _Binder          IBinder;
typedef void* HDOMAINENUM;

/* ---- BindingFlags ---- */
#define BF_InvokeMethod 0x100
#define BF_Static       0x8
#define BF_Public       0x10

/* ================================================================
 *  ICLRMetaHost
 * ================================================================ */
typedef struct ICLRMetaHostVtbl {
    BEGIN_INTERFACE
    HRESULT(STDMETHODCALLTYPE *QueryInterface)(ICLRMetaHost*, REFIID, void**);
    ULONG  (STDMETHODCALLTYPE *AddRef)(ICLRMetaHost*);
    ULONG  (STDMETHODCALLTYPE *Release)(ICLRMetaHost*);
    HRESULT(STDMETHODCALLTYPE *GetRuntime)(ICLRMetaHost*, LPCWSTR, REFIID, LPVOID*);
    /* remaining methods not needed */
    END_INTERFACE
} ICLRMetaHostVtbl;

typedef struct _ICLRMetaHost { ICLRMetaHostVtbl *lpVtbl; } ICLRMetaHost;

/* ================================================================
 *  ICLRRuntimeInfo
 * ================================================================ */

#undef  DM
#define DM(x) HRESULT(STDMETHODCALLTYPE *dummy_##x)(ICLRRuntimeInfo*)

typedef struct ICLRRuntimeInfoVtbl {
    BEGIN_INTERFACE
    HRESULT(STDMETHODCALLTYPE *QueryInterface)(ICLRRuntimeInfo*, REFIID, void**);
    ULONG  (STDMETHODCALLTYPE *AddRef)(ICLRRuntimeInfo*);
    ULONG  (STDMETHODCALLTYPE *Release)(ICLRRuntimeInfo*);
    DM(GetVersionString);
    DM(GetRuntimeDirectory);
    HRESULT(STDMETHODCALLTYPE *IsLoaded)(ICLRRuntimeInfo*, HANDLE, BOOL*);
    DM(LoadErrorString);
    DM(LoadLibrary);
    DM(GetProcAddress);
    HRESULT(STDMETHODCALLTYPE *GetInterface)(ICLRRuntimeInfo*, REFCLSID, REFIID, LPVOID*);
    HRESULT(STDMETHODCALLTYPE *IsLoadable)(ICLRRuntimeInfo*, BOOL*);
    END_INTERFACE
} ICLRRuntimeInfoVtbl;

typedef struct _ICLRRuntimeInfo { ICLRRuntimeInfoVtbl *lpVtbl; } ICLRRuntimeInfo;

/* ================================================================
 *  ICorRuntimeHost
 * ================================================================ */

#undef  DM
#define DM(x) HRESULT(STDMETHODCALLTYPE *dummy_##x)(ICorRuntimeHost*)

typedef struct ICorRuntimeHostVtbl {
    BEGIN_INTERFACE
    HRESULT(STDMETHODCALLTYPE *QueryInterface)(ICorRuntimeHost*, REFIID, void**);
    ULONG  (STDMETHODCALLTYPE *AddRef)(ICorRuntimeHost*);
    ULONG  (STDMETHODCALLTYPE *Release)(ICorRuntimeHost*);
    DM(CreateLogicalThreadState);
    DM(DeleteLogicalThreadState);
    DM(SwitchInLogicalThreadState);
    DM(SwitchOutLogicalThreadState);
    DM(LocksHeldByLogicalThread);
    DM(MapFile);
    DM(GetConfiguration);
    HRESULT(STDMETHODCALLTYPE *Start)(ICorRuntimeHost*);
    DM(Stop);
    HRESULT(STDMETHODCALLTYPE *CreateDomain)(ICorRuntimeHost*, LPCWSTR, IUnknown*, IUnknown**);
    HRESULT(STDMETHODCALLTYPE *GetDefaultDomain)(ICorRuntimeHost*, IUnknown**);
    DM(EnumDomains);
    DM(NextDomain);
    DM(CloseEnum);
    DM(CreateDomainEx);
    DM(CreateDomainSetup);
    DM(CreateEvidence);
    HRESULT(STDMETHODCALLTYPE *UnloadDomain)(ICorRuntimeHost*, IUnknown*);
    DM(CurrentDomain);
    END_INTERFACE
} ICorRuntimeHostVtbl;

typedef struct _ICorRuntimeHost { ICorRuntimeHostVtbl *lpVtbl; } ICorRuntimeHost;

/* ================================================================
 *  IAppDomain  (Load_3 at vtable index 45)
 * ================================================================ */

#undef  DM
#define DM(x) HRESULT(STDMETHODCALLTYPE *dummy_##x)(IAppDomain*)

typedef struct _AppDomainVtbl {
    BEGIN_INTERFACE
    HRESULT(STDMETHODCALLTYPE *QueryInterface)(IAppDomain*, REFIID, void**);
    ULONG  (STDMETHODCALLTYPE *AddRef)(IAppDomain*);
    ULONG  (STDMETHODCALLTYPE *Release)(IAppDomain*);
    DM(d3); DM(d4); DM(d5); DM(d6);             /* IDispatch 3-6 */
    DM(d7); DM(d8); DM(d9); DM(d10);             /* ToString..GetType 7-10 */
    DM(d11); DM(d12); DM(d13);                    /* 11-13 */
    DM(d14); DM(d15); DM(d16); DM(d17);           /* 14-17 */
    DM(d18); DM(d19); DM(d20); DM(d21);           /* 18-21 */
    DM(d22); DM(d23); DM(d24); DM(d25);           /* 22-25 */
    DM(d26); DM(d27);                              /* 26-27 */
    DM(d28); DM(d29); DM(d30); DM(d31);           /* DefineDynamicAssembly 28-36 */
    DM(d32); DM(d33); DM(d34); DM(d35); DM(d36);
    DM(d37); DM(d38); DM(d39); DM(d40);           /* CreateInstance variants 37-42 */
    DM(d41); DM(d42);
    DM(Load);                                      /* 43 */
    DM(Load_2);                                    /* 44 */
    HRESULT(STDMETHODCALLTYPE *Load_3)(            /* 45 */
        IAppDomain*, SAFEARRAY*, IAssembly**);
    END_INTERFACE
} AppDomainVtbl;

typedef struct _AppDomain { AppDomainVtbl *lpVtbl; } AppDomain;

/* ================================================================
 *  IAssembly  (GetType_2 at vtable index 17)
 * ================================================================ */

#undef  DM
#define DM(x) HRESULT(STDMETHODCALLTYPE *dummy_##x)(IAssembly*)

typedef struct _AssemblyVtbl {
    BEGIN_INTERFACE
    HRESULT(STDMETHODCALLTYPE *QueryInterface)(IAssembly*, REFIID, void**);
    ULONG  (STDMETHODCALLTYPE *AddRef)(IAssembly*);
    ULONG  (STDMETHODCALLTYPE *Release)(IAssembly*);
    DM(d3); DM(d4); DM(d5); DM(d6);             /* IDispatch */
    DM(d7); DM(d8); DM(d9); DM(d10);             /* ToString..GetType */
    DM(d11); DM(d12); DM(d13); DM(d14); DM(d15); /* CodeBase..FullName */
    DM(EntryPoint);                                /* 16 */
    HRESULT(STDMETHODCALLTYPE *GetType_2)(         /* 17 */
        IAssembly*, BSTR, IType**);
    END_INTERFACE
} AssemblyVtbl;

typedef struct _Assembly { AssemblyVtbl *lpVtbl; } Assembly;

/* ================================================================
 *  IType  (InvokeMember_3 at vtable index 57)
 * ================================================================ */

#undef  DM
#define DM(x) HRESULT(STDMETHODCALLTYPE *dummy_##x)(IType*)

typedef struct _TypeVtbl {
    BEGIN_INTERFACE
    HRESULT(STDMETHODCALLTYPE *QueryInterface)(IType*, REFIID, void**);
    ULONG  (STDMETHODCALLTYPE *AddRef)(IType*);
    ULONG  (STDMETHODCALLTYPE *Release)(IType*);
    DM(d3); DM(d4); DM(d5); DM(d6);             /* IDispatch 3-6 */
    DM(d7); DM(d8); DM(d9); DM(d10);             /* 7-10 */
    DM(d11); DM(d12); DM(d13); DM(d14);           /* 11-14 */
    DM(d15); DM(d16); DM(d17); DM(d18);           /* 15-18 */
    DM(d19); DM(d20); DM(d21); DM(d22);           /* 19-22 */
    DM(d23); DM(d24); DM(d25); DM(d26);           /* 23-26 */
    DM(d27); DM(d28); DM(d29); DM(d30);           /* 27-30 */
    DM(d31); DM(d32); DM(d33); DM(d34);           /* 31-34 */
    DM(d35); DM(d36); DM(d37); DM(d38);           /* 35-38 */
    DM(d39); DM(d40); DM(d41); DM(d42);           /* 39-42 */
    DM(d43); DM(d44); DM(d45); DM(d46);           /* 43-46 */
    DM(d47); DM(d48); DM(d49); DM(d50);           /* 47-50 */
    DM(d51); DM(d52); DM(d53); DM(d54);           /* 51-54 */
    DM(d55); DM(d56);                              /* 55-56 */
    HRESULT(STDMETHODCALLTYPE *InvokeMember_3)(    /* 57 */
        IType*, BSTR, int, IBinder*, VARIANT, SAFEARRAY*, VARIANT*);
    END_INTERFACE
} TypeVtbl;

typedef struct _Type { TypeVtbl *lpVtbl; } Type;

#undef DM
