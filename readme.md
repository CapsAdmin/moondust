# moondust (WORK IN PROGRESS)

This is an x86-64 assembler with a simple JIT written in LuaJIT with FFI.

I'm mainly doing this for educational purposes as I've always wanted to learn how binaries are executed. If all goes well I hope it can be used to do fun performance optimizations alongside LuaJIT.

It supports 32 and 64 bit general purpose registers, indirect addressing with base, index, scale and displacement, rip relative addressing, labels and jumps, calls and SSE/SSE2 scalar and packed floating point instructions. Encodings are tested against GNU as.

Instructions can be written as globals inside a function:

```lua
local Assembler = require("moondust")

local func = Assembler.assemble(function()
	local msg = "hello world!\n"

	-- syntax resembles intel style
	mov(rax, 1) -- WRITE
	mov(rdi, 1) -- STDOUT
	mov(rsi, address(msg)) -- address() keeps msg alive as long as func
	mov(rdx, #msg)
	syscall()

	jmp("no!")
		mov(rax, 777)
	label("no!")

	mov(rax, 1337)

	ret()
end, "uint64_t (*)()")

print(func())
```

Or as methods on an assembler object:

```lua
local Assembler = require("moondust")
local memory = require("moondust.memory")
local R = Assembler.Registers

local a = Assembler()
a:mov(R.rax, R.rbx + R.rcx * 4 - 0x20) -- mov rax, [rbx + rcx*4 - 0x20]
a:movsd(R.xmm0, R.rdi:memory_address()) -- movsd xmm0, [rdi]
a:call(memory.address_of_library_function("puts"))
a:ret()

local func = a:build("void (*)(double *)")
```

Each instruction fills in an instruction description which is then encoded into bytes:

```lua
-- add(R.rbx + R.rcx * 4 - 0x20, R.rax) becomes
asm:emit_instruction({
	prefix = {"rex_w"},
	opcode = {0x01},
	modrm = {mode = "indirect8", reg = 0, rm = 4},
	sib = {scale = 4, index = 1, base = 3},
	disp = -0x20,
})
```

`moondust.gas` can show what GNU as produces for the same code, which is handy when adding instructions:

```lua
local gas = require("moondust.gas")
print(gas.dump_asm("add [rbx + rcx*4 - 0x20], rax", a:compile()))
```

To run tests: `./run test` (the encoding tests need GNU binutils and are skipped without it, `nix develop` provides everything)

To require module `require('moondust')`

TODO
* 8 and 16 bit registers and operand sizes for memory operands (memory operands are 64-bit unless a register gives the size)
* AVX/VEX encoded instructions
* more instructions (test, cmov, setcc, movzx, ...)
* windows support is untested
