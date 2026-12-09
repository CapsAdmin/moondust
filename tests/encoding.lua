-- compares moondust's encoding of many operand combinations against GNU as
-- skipped when as/objcopy/nm are not available
local function has(cmd)
	local ok = os.execute(cmd .. " --version > /dev/null 2>&1")
	return ok == true or ok == 0
end

if not (has("as") and has("objcopy") and has("nm")) then
	print("skipping encoding tests, GNU binutils not found")
	return
end

local A = require("moondust")
local R = A.Registers
local cases = {}
local function add(text, fn) cases[#cases+1] = {text=text, fn=fn} end
local r64 = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15"}
local r32 = {"eax","ecx","ebx","esp","ebp","r8d","r12d","r13d","r15d"}
local function mem(base, index, scale, disp)
	local s = "["..base
	if index then s = s.."+"..index.."*"..scale end
	if disp then s = s..(disp<0 and "" or "+")..disp end
	return s.."]"
end
local function memop(base, index, scale, disp)
	local m = R[base]
	if index then m = m + R[index]*scale end
	if disp then m = m + disp elseif not index then m = m:memory_address() end
	return m
end
local mems = {}
for _, b in ipairs(r64) do
	for _, d in ipairs({false, 0, 8, -8, 1000}) do
		mems[#mems+1] = {b, nil, nil, d or nil}
	end
	for _, i in ipairs({"rax","r9","rbp","r13"}) do
		mems[#mems+1] = {b, i, 4, nil}
		mems[#mems+1] = {b, i, 2, 16}
	end
end
for _, a in ipairs(r64) do for _, b in ipairs(r64) do
	add("mov "..a..","..b, function(x) x:mov(R[a],R[b]) end)
	add("add "..a..","..b, function(x) x:add(R[a],R[b]) end)
end end
for _, a in ipairs(r32) do for _, b in ipairs(r32) do
	add("mov "..a..","..b, function(x) x:mov(R[a],R[b]) end)
end end
for _, r in ipairs(r64) do
	for _, op in ipairs({"inc","dec","neg","not","push","pop"}) do
		local m = op == "not" and "not_" or op
		add(op.." "..r, function(x) x[m](x, R[r]) end)
	end
	for _, op in ipairs({"add","sub","cmp","xor","and","or"}) do
		local m = (op=="and" or op=="or") and op.."_" or op
		add(op.." "..r..",10", function(x) x[m](x, R[r], 10) end)
		add(op.." "..r..",1000", function(x) x[m](x, R[r], 1000) end)
	end
	for _, mm in ipairs(mems) do
		local t = mem(mm[1],mm[2],mm[3],mm[4])
		add("mov "..r..",qword ptr "..t, function(x) x:mov(R[r], memop(unpack(mm,1,4))) end)
		add("mov qword ptr "..t..","..r, function(x) x:mov(memop(unpack(mm,1,4)), R[r]) end)
		add("lea "..r..","..t, function(x) x:lea(R[r], memop(unpack(mm,1,4))) end)
	end
end
for _, mm in ipairs(mems) do
	local t = mem(mm[1],mm[2],mm[3],mm[4])
	add("mov eax,dword ptr "..t, function(x) x:mov(R.eax, memop(unpack(mm,1,4))) end)
	add("mov r9d,dword ptr "..t, function(x) x:mov(R.r9d, memop(unpack(mm,1,4))) end)
end
for _, r in ipairs(r64) do
	for _, op in ipairs({"mul","imul","div","idiv"}) do add(op.." "..r, function(x) x[op](x, R[r]) end) end
	for _, op in ipairs({"shl","shr","sar","rol","ror"}) do
		add(op.." "..r..",1", function(x) x[op](x, R[r], 1) end)
		add(op.." "..r..",5", function(x) x[op](x, R[r], 5) end)
	end
	add("call "..r, function(x) x:call(R[r]) end)
	add("jmp "..r, function(x) x:jmp(R[r]) end)
	add("call qword ptr [r12+8]", function(x) x:call(R.r12 + 8) end)
	add("add qword ptr [r13+r9*8+16],"..r, function(x) x:add(R.r13 + R.r9*8 + 16, R[r]) end)
	add("sub "..r..",qword ptr [rbp-8]", function(x) x:sub(R[r], R.rbp - 8) end)
	add("mov qword ptr [rbp-16],-5", function(x) x:mov(R.rbp - 16, -5) end)
	add("add qword ptr [rsp],1000", function(x) x:add(R.rsp:memory_address(), 1000) end)
	add("inc qword ptr [r8]", function(x) x:inc(R.r8:memory_address()) end)
	add("mov "..r..",qword ptr [rip+64]", function(x) x:mov(R[r], R.rip + 64) end)
end
local xmms = {"xmm0", "xmm1", "xmm7", "xmm8", "xmm15"}
local sse_mems = {{"rax"}, {"r12", nil, nil, 8}, {"rbp", "r9", 8, -16}, {"r13", "rax", 2}}

for _, a in ipairs(xmms) do
	for _, b in ipairs(xmms) do
		for _, op in ipairs({"addss","addsd","addps","addpd","mulsd","subsd","divsd","sqrtsd","minsd","maxps","xorps","andpd","ucomisd","comiss","cvtss2sd","cvtsd2ss","unpcklps","movss","movsd","movaps","movupd","movdqu","movdqa","movq"}) do
			add(op .. " " .. a .. "," .. b, function(x) x[op](x, R[a], R[b]) end)
		end
	end

	for _, mm in ipairs(sse_mems) do
		local t = mem(mm[1], mm[2], mm[3], mm[4])
		for _, op in ipairs({"addsd","mulps","sqrtss","ucomisd","cvtss2sd","movsd","movss","movaps","movdqu"}) do
			local size = ({addsd="qword", ucomisd="qword", movsd="qword", sqrtss="dword", movss="dword", cvtss2sd="dword"})[op] or "xmmword"
			add(op .. " " .. a .. "," .. size .. " ptr " .. t, function(x) x[op](x, R[a], memop(unpack(mm, 1, 4))) end)
		end
		for _, op in ipairs({"movsd","movss","movaps","movupd","movdqa"}) do
			local size = ({movsd="qword", movss="dword"})[op] or "xmmword"
			add(op .. " " .. size .. " ptr " .. t .. "," .. a, function(x) x[op](x, memop(unpack(mm, 1, 4)), R[a]) end)
		end
		add("movq " .. a .. ",qword ptr " .. t, function(x) x:movq(R[a], memop(unpack(mm, 1, 4))) end)
		add("movq qword ptr " .. t .. "," .. a, function(x) x:movq(memop(unpack(mm, 1, 4)), R[a]) end)
		add("movd " .. a .. ",dword ptr " .. t, function(x) x:movd(R[a], memop(unpack(mm, 1, 4))) end)
		add("movd dword ptr " .. t .. "," .. a, function(x) x:movd(memop(unpack(mm, 1, 4)), R[a]) end)
		add("cvtsi2sd " .. a .. ",dword ptr " .. t, function(x) x:cvtsi2sd(R[a], memop(unpack(mm, 1, 4))) end)
		add("cvttsd2si rax,qword ptr " .. t, function(x) x:cvttsd2si(R.rax, memop(unpack(mm, 1, 4))) end)
	end

	for _, r in ipairs({"rax", "r9", "eax", "r12d"}) do
		local wide = r:sub(1, 1) == "r" and not r:find("d$")
		if wide then
			add("movq " .. a .. "," .. r, function(x) x:movq(R[a], R[r]) end)
			add("movq " .. r .. "," .. a, function(x) x:movq(R[r], R[a]) end)
		else
			add("movd " .. a .. "," .. r, function(x) x:movd(R[a], R[r]) end)
			add("movd " .. r .. "," .. a, function(x) x:movd(R[r], R[a]) end)
		end
		for _, op in ipairs({"cvtsi2sd", "cvtsi2ss"}) do
			add(op .. " " .. a .. "," .. r, function(x) x[op](x, R[a], R[r]) end)
		end
		for _, op in ipairs({"cvttsd2si", "cvttss2si", "cvtsd2si", "cvtss2si"}) do
			add(op .. " " .. r .. "," .. a, function(x) x[op](x, R[r], R[a]) end)
		end
	end
end

-- 8-bit registers and sized memory operands
local r8 = {"al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r12b", "r13b", "r15b"}
local sized_mems = {{"rax"}, {"rsp", nil, nil, 8}, {"rbp", "r9", 8, -16}, {"r13", "rax", 2}, {"r12", "r12", 4, 1000}}

for _, a in ipairs(r8) do
	for _, b in ipairs(r8) do
		add("mov " .. a .. "," .. b, function(x) x:mov(R[a], R[b]) end)
		add("add " .. a .. "," .. b, function(x) x:add(R[a], R[b]) end)
		add("cmp " .. a .. "," .. b, function(x) x:cmp(R[a], R[b]) end)
	end

	add("mov " .. a .. ",200", function(x) x:mov(R[a], 200) end)
	add("mov " .. a .. ",-1", function(x) x:mov(R[a], -1) end)
	for _, op in ipairs({"add", "sub", "cmp", "xor", "and", "or"}) do
		local m = (op == "and" or op == "or") and op .. "_" or op
		add(op .. " " .. a .. ",10", function(x) x[m](x, R[a], 10) end)
		add(op .. " " .. a .. ",255", function(x) x[m](x, R[a], 255) end)
	end
	for _, op in ipairs({"inc", "dec", "neg", "not", "mul", "div"}) do
		local m = op == "not" and "not_" or op
		add(op .. " " .. a, function(x) x[m](x, R[a]) end)
	end
	for _, op in ipairs({"shl", "shr", "sar"}) do
		add(op .. " " .. a .. ",1", function(x) x[op](x, R[a], 1) end)
		add(op .. " " .. a .. ",3", function(x) x[op](x, R[a], 3) end)
		add(op .. " " .. a .. ",cl", function(x) x[op](x, R[a], R.cl) end)
	end

	for _, mm in ipairs(sized_mems) do
		local t = mem(mm[1], mm[2], mm[3], mm[4])
		add("mov byte ptr " .. t .. "," .. a, function(x) x:mov(memop(unpack(mm, 1, 4)), R[a]) end)
		add("mov " .. a .. ",byte ptr " .. t, function(x) x:mov(R[a], memop(unpack(mm, 1, 4))) end)
		add("add " .. a .. ",byte ptr " .. t, function(x) x:add(R[a], memop(unpack(mm, 1, 4)):byte()) end)
	end
end

for _, r in ipairs({"rax", "r9", "rsp"}) do
	for _, op in ipairs({"shl", "sar", "rol"}) do
		add(op .. " " .. r .. ",cl", function(x) x[op](x, R[r], R.cl) end)
	end
end

for _, mm in ipairs(sized_mems) do
	local t = mem(mm[1], mm[2], mm[3], mm[4])
	local function m() return memop(unpack(mm, 1, 4)) end
	for size, name in pairs({[8] = "byte", [32] = "dword", [64] = "qword"}) do
		add("mov " .. name .. " ptr " .. t .. ",100", function(x) x:mov(m()[name](m()), 100) end)
		add("add " .. name .. " ptr " .. t .. ",100", function(x) x:add(m()[name](m()), 100) end)
		add("cmp " .. name .. " ptr " .. t .. ",-5", function(x) x:cmp(m()[name](m()), -5) end)
		add("inc " .. name .. " ptr " .. t, function(x) x:inc(m()[name](m())) end)
		add("neg " .. name .. " ptr " .. t, function(x) x:neg(m()[name](m())) end)
		add("shl " .. name .. " ptr " .. t .. ",cl", function(x) x:shl(m()[name](m()), R.cl) end)
		add("shr " .. name .. " ptr " .. t .. ",4", function(x) x:shr(m()[name](m()), 4) end)
	end
	add("add " .. "dword ptr " .. t .. ",1000", function(x) x:add(m():dword(), 1000) end)
	add("mov ecx,dword ptr " .. t, function(x) x:mov(R.ecx, m():dword()) end)
	add("lea eax," .. t, function(x) x:lea(R.eax, m()) end)
	add("cvtsi2sd xmm3,qword ptr " .. t, function(x) x:cvtsi2sd(R.xmm3, m():qword()) end)
end

-- zero and sign extension
for _, d in ipairs({"eax", "r9d", "rax", "rsp", "r15"}) do
	for _, b in ipairs({"al", "sil", "r12b"}) do
		add("movzx " .. d .. "," .. b, function(x) x:movzx(R[d], R[b]) end)
		add("movsx " .. d .. "," .. b, function(x) x:movsx(R[d], R[b]) end)
	end
	for _, mm in ipairs(sized_mems) do
		local t = mem(mm[1], mm[2], mm[3], mm[4])
		local function m() return memop(unpack(mm, 1, 4)) end
		add("movzx " .. d .. ",byte ptr " .. t, function(x) x:movzx(R[d], m():byte()) end)
		add("movzx " .. d .. ",word ptr " .. t, function(x) x:movzx(R[d], m():word()) end)
		add("movsx " .. d .. ",byte ptr " .. t, function(x) x:movsx(R[d], m():byte()) end)
		add("movsx " .. d .. ",word ptr " .. t, function(x) x:movsx(R[d], m():word()) end)
		if d:sub(1, 1) == "r" and not d:find("d$") then
			add("movsxd " .. d .. ",dword ptr " .. t, function(x) x:movsxd(R[d], m():dword()) end)
		end
	end
	if d:sub(1, 1) == "r" and not d:find("d$") then
		add("movsxd " .. d .. ",ecx", function(x) x:movsx(R[d], R.ecx) end)
		add("movsxd " .. d .. ",r13d", function(x) x:movsx(R[d], R.r13d) end)
	end
end

-- condition codes
for _, cc in ipairs({"o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g"}) do
	for _, r in ipairs({"al", "dil", "r10b"}) do
		add("set" .. cc .. " " .. r, function(x) x["set" .. cc](x, R[r]) end)
	end
	add("set" .. cc .. " byte ptr [r12+8]", function(x) x["set" .. cc](x, R.r12 + 8) end)
	for _, pair in ipairs({{"eax", "ecx"}, {"rax", "r9"}, {"r15", "rsp"}}) do
		add("cmov" .. cc .. " " .. pair[1] .. "," .. pair[2], function(x) x["cmov" .. cc](x, R[pair[1]], R[pair[2]]) end)
	end
	add("cmov" .. cc .. " rdx,qword ptr [rbp-8]", function(x) x["cmov" .. cc](x, R.rdx, R.rbp - 8) end)
end

add("mov dword ptr [eax+4],ecx", function(x) x:mov(R.eax + 4, R.ecx) end)
add("mov rax,qword ptr [r12*4+256]", function(x) x:mov(R.rax, R.r12*4 + 256) end)
add("lea rax,[r12+r12*2]", function(x) x:lea(R.rax, R.r12 + R.r12*2) end)
add("push 1337", function(x) x:push(1337) end)
add("syscall", function(x) x:syscall() end)
add("mov eax,-1", function(x) x:mov(R.eax, -1, true) end)
add("movabs rax,0x1122334455667788", function(x) x:mov(R.rax, 0x1122334455667788ULL) end)

-- assemble every case with a label in front so we can find where each one starts
local tmp = os.tmpname()
local f = assert(io.open(tmp .. ".s", "w"))
f:write(".intel_syntax noprefix\n")

for i, c in ipairs(cases) do
	f:write(("L%d: %s\n"):format(i, c.text))
end

f:write(("L%d: nop\n"):format(#cases + 1))
f:close()
local ok = os.execute(
	("as --64 -o %s.o %s.s && objcopy -O binary -j .text %s.o %s.bin && nm %s.o > %s.nm"):format(tmp, tmp, tmp, tmp, tmp, tmp)
)
assert(ok == true or ok == 0, "failed to assemble reference encodings")
local bin = assert(io.open(tmp .. ".bin", "rb")):read("*a")
local offsets = {}

for line in io.lines(tmp .. ".nm") do
	local addr, n = line:match("(%x+) %a L(%d+)")

	if addr then offsets[tonumber(n)] = tonumber(addr, 16) end
end

for _, ext in ipairs({"", ".s", ".o", ".bin", ".nm"}) do
	os.remove(tmp .. ext)
end

local function hex(s)
	return (s:gsub(".", function(c)
		return ("%02X "):format(c:byte())
	end))
end

local failures = {}

for i, c in ipairs(cases) do
	local want = bin:sub(offsets[i] + 1, offsets[i + 1])
	local asm = A()
	local ok, err = pcall(c.fn, asm)
	local got = ok and table.concat(asm.code) or nil

	if got ~= want then
		table.insert(
			failures,
			("%-40s want %-24s got %s"):format(c.text, hex(want), ok and hex(got) or tostring(err))
		)
	end
end

if #failures > 0 then
	for i = 1, math.min(#failures, 40) do
		print(failures[i])
	end

	error(("%d/%d encodings differ from GNU as"):format(#failures, #cases))
end

print(("encoding matches GNU as for %d instructions"):format(#cases))
