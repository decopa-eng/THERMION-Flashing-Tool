"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const files=["src/win32_ui/include/thermion/ui/window.hpp","src/win32_ui/renderer.hpp","src/win32_ui/renderer.cpp","src/win32_ui/window.cpp","src/win32_ui/drop.hpp","src/win32_ui/drop.cpp"];
for(const p of files){const s=read(p).replace(/\/\/[^\n]*/g,"");
 for(const match of s.matchAll(/^\s*#\s*include\s*[<"]([^>"]+)[>"]/gm))if(!["thermion/presentation/view.hpp","thermion/ui/window.hpp","windows.h","memory","d2d1.h","dwrite.h","wrl/client.h","renderer.hpp","algorithm","cwchar","exception","thermion/platform/intake.hpp","drop.hpp","oleidl.h","ole2.h","shellapi.h","shlobj.h","commdlg.h","cstring"].includes(match[1]))throw Error("M19 include boundary "+match[1]);
 if(/ModelPolicy|Permit|erase_sector|program_page|native_port|CreateFile|thermion\/transport|SetTimer\s*\(|ShellExecute|WinHttp|CreateProcess/.test(s))throw Error("M19 authority/idle boundary");
}
const c=read("src/win32_ui/window.cpp"),r=read("src/win32_ui/renderer.cpp");
for(const x of ["WM_DPICHANGED","IsDialogMessageW","SPI_GETCLIENTAREAANIMATION","WM_PAINT","WM_CLOSE","v==last"])if(!c.includes(x))throw Error("M19 missing "+x);
for(const x of ["D2DERR_RECREATE_TARGET","D2D1_RENDER_TARGET_TYPE_HARDWARE","D2D1_RENDER_TARGET_TYPE_SOFTWARE","DWriteCreateFactory","EndDraw"])if(!r.includes(x))throw Error("M19 renderer missing "+x);
console.log("M19_NATIVE_UI_BOUNDARY_PASS no device, write, reset or timer authority");
