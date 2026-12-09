local Assembler = require("moondust")
local memory = require("moondust.memory")
local R = Assembler.Registers

local a = Assembler()
local ms = 2000

do
	-- 32 bytes of shadow space for the callee, plus 8 to keep the stack 16 byte aligned
	a:sub(R.rsp, 40)
	a:mov(R.rcx, ms)
	a:call(memory.address_of_library_function("Sleep", "Kernel32.dll"))
	a:add(R.rsp, 40)
	a:ret()
end

local func = a:build("void (*)()")

print("sleeping for " .. (ms / 1000) .. " seconds..")
local t = os.clock()
func()
print("slept for " .. (os.clock() - t) .. " seconds")
