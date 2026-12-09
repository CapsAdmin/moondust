-- compares computing the length of many vec3s in assembly vs LuaJIT
local ffi = require("ffi")
local Assembler = require("moondust")

-- void lengths(const double *vectors, double *out, int64_t count)
local lengths = Assembler.assemble(function()
	local i = rax

	xor(i, i)

	label("loop")
		cmp(i, rdx)
		jge("done")

		movsd(xmm0, rdi:memory_address())
		mulsd(xmm0, xmm0)
		movsd(xmm1, rdi + 8)
		mulsd(xmm1, xmm1)
		addsd(xmm0, xmm1)
		movsd(xmm1, rdi + 16)
		mulsd(xmm1, xmm1)
		addsd(xmm0, xmm1)
		sqrtsd(xmm0, xmm0)
		movsd(rsi + i * 8, xmm0)

		add(rdi, 24)
		inc(i)
		jmp("loop")
	label("done")

	ret()
end, "void (*)(const double *, double *, int64_t)")

local function lengths_lua(vectors, out, count)
	for i = 0, count - 1 do
		local x, y, z = vectors[i * 3], vectors[i * 3 + 1], vectors[i * 3 + 2]
		out[i] = math.sqrt(x * x + y * y + z * z)
	end
end

local count = 1000000
local vectors = ffi.new("double[?]", count * 3)
local out_asm = ffi.new("double[?]", count)
local out_lua = ffi.new("double[?]", count)

for i = 0, count * 3 - 1 do
	vectors[i] = math.random() * 100
end

local function bench(name, func, out)
	func(vectors, out, count) -- warm up
	local t = os.clock()

	for _ = 1, 20 do
		func(vectors, out, count)
	end

	print(("%-8s %.3f seconds"):format(name, os.clock() - t))
end

bench("asm", lengths, out_asm)
bench("luajit", lengths_lua, out_lua)

for i = 0, count - 1 do
	assert(out_asm[i] == out_lua[i], "results differ at " .. i)
end

print("results match")
