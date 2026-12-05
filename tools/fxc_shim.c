#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3dcompiler.h>
#ifndef D3D_COMPILE_STANDARD_FILE_INCLUDE
#define D3D_COMPILE_STANDARD_FILE_INCLUDE ((ID3DInclude *)(UINT_PTR)1)
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef HRESULT(WINAPI *PFN_D3DCompileFromFile)(
    LPCWSTR pFileName,
    const D3D_SHADER_MACRO *pDefines,
    ID3DInclude *pInclude,
    LPCSTR pEntrypoint,
    LPCSTR pTarget,
    UINT Flags1,
    UINT Flags2,
    ID3DBlob **ppCode,
    ID3DBlob **ppErrorMsgs
);

int main(int argc, char **argv) {
    const char *target = NULL;
    const char *entry = NULL;
    const char *out_header = NULL;
    const char *var_name = "g_main";
    const char *shader_path = NULL;
    UINT flags = D3DCOMPILE_OPTIMIZATION_LEVEL1;

    for (int i = 1; i < argc; i++) {
        if ((strcmp(argv[i], "/T") == 0 || strcmp(argv[i], "-T") == 0) && i + 1 < argc) {
            target = argv[++i];
        } else if ((strcmp(argv[i], "/E") == 0 || strcmp(argv[i], "-E") == 0) && i + 1 < argc) {
            entry = argv[++i];
        } else if ((strcmp(argv[i], "/Fh") == 0 || strcmp(argv[i], "-Fh") == 0) && i + 1 < argc) {
            out_header = argv[++i];
        } else if ((strcmp(argv[i], "/Vn") == 0 || strcmp(argv[i], "-Vn") == 0) && i + 1 < argc) {
            var_name = argv[++i];
        } else if (strcmp(argv[i], "/O0") == 0 || strcmp(argv[i], "-O0") == 0) {
            flags = D3DCOMPILE_OPTIMIZATION_LEVEL0;
        } else if (strcmp(argv[i], "/O1") == 0 || strcmp(argv[i], "-O1") == 0) {
            flags = D3DCOMPILE_OPTIMIZATION_LEVEL1;
        } else if (strcmp(argv[i], "/O2") == 0 || strcmp(argv[i], "-O2") == 0) {
            flags = D3DCOMPILE_OPTIMIZATION_LEVEL2;
        } else if (strcmp(argv[i], "/O3") == 0 || strcmp(argv[i], "-O3") == 0) {
            flags = D3DCOMPILE_OPTIMIZATION_LEVEL3;
        } else if (argv[i][0] != '/' && argv[i][0] != '-') {
            shader_path = argv[i];
        }
    }

    if (!target || !entry || !out_header || !shader_path) {
        fprintf(stderr, "fxc_shim: missing required args (/T /E /Fh <shader>)\n");
        return 1;
    }

    HMODULE dll = LoadLibraryA("d3dcompiler_47.dll");
    if (!dll) {
        fprintf(stderr, "fxc_shim: failed to load d3dcompiler_47.dll (err=%lu)\n", GetLastError());
        return 1;
    }

    PFN_D3DCompileFromFile compile_fn =
        (PFN_D3DCompileFromFile)(void *)GetProcAddress(dll, "D3DCompileFromFile");
    if (!compile_fn) {
        fprintf(stderr, "fxc_shim: D3DCompileFromFile not found in d3dcompiler_47.dll\n");
        FreeLibrary(dll);
        return 1;
    }

    int wlen = MultiByteToWideChar(CP_UTF8, 0, shader_path, -1, NULL, 0);
    if (wlen <= 0) {
        fprintf(stderr, "fxc_shim: failed to convert shader path to UTF-16\n");
        FreeLibrary(dll);
        return 1;
    }

    wchar_t *wpath = (wchar_t *)malloc((size_t)wlen * sizeof(wchar_t));
    if (!wpath) {
        FreeLibrary(dll);
        return 1;
    }
    MultiByteToWideChar(CP_UTF8, 0, shader_path, -1, wpath, wlen);

    ID3DBlob *code = NULL;
    ID3DBlob *errors = NULL;
    HRESULT hr = compile_fn(
        wpath,
        NULL,
        D3D_COMPILE_STANDARD_FILE_INCLUDE,
        entry,
        target,
        flags,
        0,
        &code,
        &errors
    );
    free(wpath);

    if (FAILED(hr) || !code) {
        if (errors) {
            const char *msg = (const char *)ID3D10Blob_GetBufferPointer(errors);
            size_t len = ID3D10Blob_GetBufferSize(errors);
            fwrite(msg, 1, len, stderr);
            ID3D10Blob_Release(errors);
        } else {
            fprintf(stderr, "fxc_shim: D3DCompileFromFile failed with HRESULT 0x%08lx\n", (unsigned long)hr);
        }
        if (code) {
            ID3D10Blob_Release(code);
        }
        FreeLibrary(dll);
        return 1;
    }

    if (errors) {
        ID3D10Blob_Release(errors);
    }

    FILE *fp = fopen(out_header, "wb");
    if (!fp) {
        fprintf(stderr, "fxc_shim: failed to open output header '%s'\n", out_header);
        ID3D10Blob_Release(code);
        FreeLibrary(dll);
        return 1;
    }

    const unsigned char *bytes = (const unsigned char *)ID3D10Blob_GetBufferPointer(code);
    size_t size = ID3D10Blob_GetBufferSize(code);

    fprintf(fp, "const BYTE %s[] =\n{\n", var_name);
    for (size_t i = 0; i < size; i++) {
        if (i % 16 == 0) {
            fprintf(fp, "    ");
        }
        fprintf(fp, "%u", (unsigned int)bytes[i]);
        if (i + 1 < size) {
            fputc(',', fp);
            fputc((i % 16 == 15) ? '\n' : ' ', fp);
        }
    }
    fprintf(fp, "\n};\n");

    fclose(fp);
    ID3D10Blob_Release(code);
    FreeLibrary(dll);
    return 0;
}
