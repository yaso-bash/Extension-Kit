all: bof

bof:
	@(mkdir _bin 2>/dev/null) && echo '[+] creating _bin' || echo '[!] _bin exists'
	@(x86_64-w64-mingw32-gcc -w -Wno-incompatible-pointer-types -Os -fno-builtin -s -I No-Consolation/include -c -o _bin/execute-assembly.x64.o execute-assembly/inlineExecute-Assembly.c && x86_64-w64-mingw32-strip --strip-unneeded _bin/execute-assembly.x64.o) && echo '[+] execute-assembly' || echo '[!] execute-assembly build failed'

	@(x86_64-w64-mingw32-gcc -w -Wno-incompatible-pointer-types -Os -fno-builtin -mno-stack-arg-probe -s -I No-Consolation/include -I hollow -c -o _bin/hollow.x64.o hollow/hollow.c && x86_64-w64-mingw32-strip --strip-unneeded _bin/hollow.x64.o) && echo '[+] hollow.x64' || echo '[!] hollow.x64 build failed'
	@(i686-w64-mingw32-gcc -w -Wno-incompatible-pointer-types -Os -fno-builtin -mno-stack-arg-probe -s -I No-Consolation/include -I hollow -c -o _bin/hollow.x32.o hollow/hollow.c && i686-w64-mingw32-strip --strip-unneeded _bin/hollow.x32.o) && echo '[+] hollow.x32' || echo '[!] hollow.x32 build failed'

	@$(MAKE) --no-print-directory -C No-Consolation
	@cp No-Consolation/_bin/*.o _bin/


clean:
	@(rm -rf _bin)