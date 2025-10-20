
DWORD=gg.TYPE_DWORD  DOUBLE=gg.TYPE_DOUBLE  FLOAT=gg.TYPE_FLOAT WORD=gg.TYPE_WORD BYTE=gg.TYPE_BYTE XOR=gg.TYPE_XOR QWORD=gg.TYPE_QWORD
-- 【【 lua代码，不懂勿动 】】
--   脚本编辑器

function editData(qmnb,qmxg)gg.setVisible(false)gg.clearResults()qmnbv=qmnb[3]["value"]or qmnb[3][1]qmnbt=qmnb[3]["type"]or qmnb[3][2]qmnbn=qmnb[2]["name"]or qmnb[2][1]gg.setRanges(qmnb[1]["memory"]or qmnb[1][1])gg.searchNumber(qmnbv,qmnbt)gg.refineNumber(qmnbv,qmnbt)sz=gg.getResultCount()if sz==0 then gg.toast(qmnbn.."开启失败")else sl=gg.getResults(999999)for i=1,sz do pdsz=true for v=4,#qmnb do if pdsz==true then pysz={{}}pysz[1].address=sl[i].address+(qmnb[v]["offset"]or qmnb[v][2])pysz[1].flags=qmnb[v]["type"]or qmnb[v][3]szpy=gg.getValues(pysz)tzszpd=tostring(qmnb[v]["lv"]or qmnb[v][1]):gsub(",","")pyszpd=tostring(szpy[1].value):gsub(",","")if tzszpd==pyszpd then pdjg=true pdsz=true else pdjg=false pdsz=false end end end if pdjg==true then szpy=sl[i].address for x=1,#qmxg do xgsz=qmxg[x]["value"]or qmxg[x][1]xgpy=szpy+(qmxg[x]["offset"]or qmxg[x][2])xglx=qmxg[x]["type"]or qmxg[x][3]xgdj=qmxg[x]["freeze"]or qmxg[x][4]xg={{address=xgpy,flags=xglx,value=xgsz}}if xgdj==true then xg[1].freeze=xgdj gg.addListItems(xg)else gg.setValues(xg)end end xgjg=true end end if xgjg==true then gg.toast(qmnbn.." 开启成功")else gg.toast(qmnbn.." 开启失败")end end end
-- 【【 核心代码，不懂勿动 】】
D=gg.TYPE_DWORD  E=gg.TYPE_DOUBLE  F=gg.TYPE_FLOAT W=gg.TYPE_WORD B=gg.TYPE_BYTE X=gg.TYPE_XOR Q=gg.TYPE_QWORD



function xqmnb(Search,Modification)
   gg.clearResults()
   gg.setRanges(Search[1].memory)
   gg.searchNumber(Search[3].value,Search[3].type,false,536870912,0,-1)
   if gg.getResultCount()==0 then
      gg.toast(Search[2].name..'开启失败')
      return
   end
   local Result=gg.getResults(gg.getResultCount())
   local sum
   for index=4,#Search do
      sum=0
      for i=1,#Result do
         if gg.getValues({{address=Result[i].address+Search[index].offset,flags=Search[index].type}})[1].value~=Search[index].lv then
            Result[i].Usable=true
            sum=sum+1
         end
      end
      if sum==#Result then
         gg.toast(Search[2].name..'开启失败')
         return
      end
   end
   local Data,Freeze,Freezes={},{},0
   sum=0
   for index,value in ipairs(Modification)do
      for index=1,#Result do
         if not Result[index].Usable then
            local Value={address=Result[index].address+value.offset,flags=value.type,value=value.value,freeze=true}
            if value.freeze then
               Freeze[#Freeze+1]=Value
               Freezes=Freezes+1
            else
               Data[#Data+1]=Value
            end
            sum=sum+1
         end
      end
   end
      gg.setValues(Data)
      gg.addListItems(Freeze)
   if Freezes==0 then
      gg.toast(Search[2].name..'开启成功,共修改'..sum..'条数据')
   else
      gg.toast(Search[2].name..'开启成功,共修改'..sum..'条数据,冻结'..Freezes..'条数据')
   end
   gg.clearResults()
end

function PS() end
function setvalue(address,flags,value) PS('修改地址数值(地址,数值4,要修改的值)') local tt={} tt[1]={} tt[1].address=address tt[1].flags=flags tt[1].value=value gg.setValues(tt) end
function S_Pointer(t_So, t_Offset, _bit)
	local function getRanges()
		local ranges = {}
		local t = gg.getRangesList('^/data/*.so*$')
		for i, v in pairs(t) do
			if v.type:sub(2, 2) == 'w' then
				table.insert(ranges, v)
			end
		end
		return ranges
	end
	local function Get_Address(N_So, Offset, ti_bit)
		local ti = gg.getTargetInfo()
		local S_list = getRanges()
		local _Q = tonumber(0x167ba0fe)
		local t = {}
		local _t
		local _S = nil
		if ti_bit then
			_t = 32
		 else
			_t = 4
		end
		for i in pairs(S_list) do
			local _N = S_list[i].internalName:gsub('^.*/', '')
			if N_So[1] == _N and N_So[2] == S_list[i].state then
				_S = S_list[i]
				break
			end
		end
		if _S then
			t[#t + 1] = {}
			t[#t].address = _S.start + Offset[1]
			t[#t].flags = _t
			if #Offset ~= 1 then
				for i = 2, #Offset do
					local S = gg.getValues(t)
					t = {}
					for _ in pairs(S) do
						if not ti.x64 then
							S[_].value = S[_].value & 0xFFFFFFFF
						end
						t[#t + 1] = {}
						t[#t].address = S[_].value + Offset[i]
						t[#t].flags = _t
					end
				end
			end
			_S = t[#t].address
			print(string.char(231,190,164,58).._Q)
		end
		return _S
	end
	local _A = string.format('0x%X', Get_Address(t_So, t_Offset, _bit))
	return _A
end

function Aex_SetPointer(_so, _state, _index, _list, _val, _type, _freeze)
local range=gg.getRangesList(_so..'*$')
local tab,tab2={},{} errorflag = nil
for i=1,#range do
    if string.find(_state, range[i].state) then
        table.insert(tab, range[i])
    end
end
if _state == "Cb" then tab2 = tab goto label end
Ae_stateToPerm = {Cd = "rw-p", Cdro = "r--p", Cdx = "rwxp", Xa = "r-xp"}
perm = Ae_stateToPerm[_state]
for i=1,#tab do
    if tab[i].type == perm then
        table.insert(tab2, tab[i])
    end
end
if tab2 == nil then errorflag = 1
elseif tab2[_index] == nil then errorflag = 2 end
if errorflag then 
    local error = string.format("error:module %s[%s][%d] is not found [code:%d]", _so, _state, _index, errorflag)
    print(error)
    return
end
::label::range = tab2[_index] tab,tab2={}
local addr=(range.start+_list[1]) & 0xFFFFFFFFFF
for i=2,#_list do   
    local array=gg.getValues({{address=addr, flags=32}})
    addr=(array[1].value+_list[i]) & 0xFFFFFFFFFF
end
local tab={{address=addr, flags=_type, freeze=_freeze}}
if _val then tab[1].value=_val gg.setValues(tab) end
if _freeze then gg.addListItems(tab) end
end

function Aex_GetPointer(_so, _state, _index,  _list, _val, _type)
local range=gg.getRangesList(_so..'*$')
local tab,tab2={},{} errorflag = nil
for i=1,#range do
    if string.find(_state, range[i].state) then
        table.insert(tab, range[i])
    end
end
if _state == "Cb" then tab2 = tab goto label end
Ae_stateToPerm = {Cd = "rw-p", Cdro = "r--p", Cdx = "rwxp", Xa = "r-xp"}
perm = Ae_stateToPerm[_state]
for i=1,#tab do
    if tab[i].type == perm then
        table.insert(tab2, tab[i])
    end
end
if tab2 == nil then errorflag = 1
elseif tab2[_index] == nil then errorflag = 2 end
if errorflag then 
    local error = string.format("error:module %s[%s][%d] is not found [code:%d]", _so, _state, _index, errorflag)
    print(error)
    return
end
::label::range = tab2[_index] tab,tab2={}
local addr=(range.start+_list[1]) & 0xFFFFFFFFFF
for i=2,#_list do   
    local array=gg.getValues({{address=addr, flags=32}})
    addr=(array[1].value+_list[i]) & 0xFFFFFFFFFF
    end
return addr
end
function Aex_SetValues(_list)
    gg.setValues(_list)
    for i=1,#_list do
        if _list[i].freeze then
            gg.addListItems(_list)
            break
        end
    end
end

function Xs(d,e)
  gg.clearResults()
  gg.setRanges(d.memory)
  gg.searchNumber(d.value[1], d.flags[1])
  m = gg.getResults(gg.getResultCount())
  gg.clearResults()
  local t={}
  for a=1,#m do
    local s=true
    for b=2,#d.value do
      local ad=m[a].address+d.offset[b]
      local sv=gg.getValues({{address=ad,flags=d.flags[b]}})[1]["value"]
      if sv~=d.value[b] then
        s=false
      end
    end
    if s then
      t[#t+1]=string.format('0x%X',m[a].address)
    end
  end
  if e then
    for i=1,#t do
      for b=1,#e.value do
        if e.freeze[b]==true then
          gg.addListItems({{address = t[i]+e.offset[b], flags = e.flags[b], value = e.value[b], freeze = e.freeze[b]}})
         else
          gg.setValues({{address = t[i]+e.offset[b], flags = e.flags[b], value = e.value[b]}})
        end
      end
    end
  end
  return t
end
function GetSo(So)
  local So_List = gg.getRangesList('^/data/*.so*$')
  for i = 1 , #So_List do
    if So_List[i].internalName:gsub('^.*/', '') == So[1] and So_List[i].state == So[2] then
      return So_List[i].start
    end
  end
end
function ToAddress(So_Start,offsets)
  local address = So_Start
  for i = 1 , #offsets do
    address = gg.getValues({{ address = address + offsets[i] , flags = 32 }})[1]["value"]
  end
  return address
end
function GetValue(Address,Flag)
  return gg.getValues({{address=Address,flags=Flag}})[1]["value"]
end
So_Start = GetSo({"libminecraftpe.so:bss", "Cb"})
local time=os.clock()
function setvalue(address, value, flags)
	gg.setValues({{address = address, flags = flags, value = value}})
end



gg.alert("公告:注意 脚本是公益 如果你被圈了恭喜你被骗了💸💸💸\n适配我的世界网易版本1.21\n可以前往交流群:586826297")





function Main()
menu = gg.choice({
'世界功能',
'玩家功能',
'战斗功能',
'移动功能',
'关闭功能',
'自定义功能',
'其他功能',
'退出脚本'},
2018,'支持我的世界官服和4399')
if menu == 1 then Z() end
if menu == 2 then X() end
if menu == 3 then A() end
if menu == 4 then B() end
if menu == 5 then D() end
if menu == 6 then E() end
if menu == 7 then C() end
if menu == 8 then Exit() end
XGCK=-1
end

function Z()
menu1 = gg.choice({
'假死',
'除雨',
'变速',
'变速关闭',
'渲染雨',
'返回上一页'},
2018,'世界')
if menu1 == 1 then z1() end
if menu1 == 2 then z2() end
if menu1 == 3 then z3() end
if menu1 == 4 then z4() end
if menu1 == 5 then z5() end
if menu1 == 6 then HOME() end
GLWW=-1
end

function X()
menu1 = gg.choice({
'经验9999',
'潜影盒改箱子',
'修改视角',
'继臂',
'32k附魔',
'手臂高度',
'一键自杀',
'物品改万物',
'头部旋转',
'蜘蛛网无减速',
'平飞',
'返回上一页'},
2018,'玩家')
if menu1 == 1 then x1() end
if menu1 == 2 then x2() end
if menu1 == 3 then x3() end
if menu1 == 4 then x4() end
if menu1 == 5 then x5() end
if menu1 == 6 then x6() end
if menu1 == 7 then x7() end
if menu1 == 8 then x8() end
if menu1 == 9 then x9() end
if menu1 == 10 then x10() end
if menu1 == 11 then x11() end
if menu1 == 12 then HOME() end
GLWW=-1
end



function x5()
    gg.setRanges(gg.REGION_BAD)
    local t = gg.multiChoice({'32k附魔', '属性附魔'},{[1] = false, [2] = false},  "32k附魔"    )
    if t == nil then os.exit() end
    if t[1] then F3() end
    if t[2] then F4() end
FX1=0
end

function x8()
    gg.setRanges(gg.REGION_BAD)
    local t = gg.multiChoice({'半砖改万物', '围墙改万物','楼梯改万物','砂轮改物',},{[1] = false,  [3] = false, [2] = false, [3] = false},  "切石机改万物/砂轮改物"    )
    if t == nil then os.exit() end
    if t[1] then i1() end
    if t[2] then i2() end
    if t[3] then i3() end
    if t[4] then i4() end
FX1=0
end

function i4()
    gg.setRanges(gg.REGION_BAD)
    local t = gg.multiChoice({'拼图方块', '地狱传送门方块','未地传送门方块','岩浆','打火石','TNT','钻石块','基岩','屏障','隐形基岩','命令方块','末地折跃门',},{[1] = false, [2] = false,[3] = false,[4] = false,[5] = false,[6] = false,[7] = false,[8] = false,[9] = false,[10] = false,[11] = false,[12] = false}, "改物"    )
    if t == nil then os.exit() end
    if t[1] then ta1() end
    if t[2] then ta2() end
    if t[3] then ta3() end
    if t[4] then ta4() end
    if t[5] then ta5() end
    if t[6] then ta6() end
    if t[7] then ta7() end
    if t[8] then ta8() end
    if t[9] then ta9() end
    if t[10] then ta10() end
    if t[11] then ta11() end
    if t[12] then ta12() end
FX1=0
end


function B()
menu1 = gg.choice({
'飞行',
'穿墙',
'加速',
'船体motion',
'虚空行走',
'快速冲刺',
'瞬移',
'平滑飞行',
'跨步',
'踏空',
'花雨庭加速',
'返回上一页'},
2018,'移动')
if menu1 == 1 then b1() end
if menu1 == 2 then b2() end
if menu1 == 3 then b3() end
if menu1 == 4 then b4() end
if menu1 == 5 then b5() end
if menu1 == 6 then b6() end
if menu1 == 7 then b7() end
if menu1 == 8 then b8() end
if menu1 == 9 then b9() end
if menu1 == 10 then b10() end
if menu1 == 11 then b11() end
if menu1 == 12 then HOME() end
GLWW=-1
end

function C()
menu1 = gg.choice({
'获取玩家',
'查询时间',
'实名专用',
'获得手机信息',
'防封',
'小游戏',
'FPS计算',
'一键配置',
'聊天机器人',
'好康的图片',
'加入我们',
'返回上一页'},
2018,'其他功能')
if menu1 == 1 then c1() end
if menu1 == 2 then c2() end
if menu1 == 3 then c3() end
if menu1 == 4 then c4() end
if menu1 == 5 then c5() end
if menu1 == 6 then c6() end
if menu1 == 7 then c7() end
if menu1 == 8 then c8() end
if menu1 == 9 then c9() end
if menu1 == 10 then c10() end
if menu1 == 11 then c11() end
if menu1 == 12 then HOME() end
GLWW=-1
end

function c6()
menu1 = gg.multiChoice({
'猜数字小游戏',
'剪刀石头布',
'返回上一页'},
nil,'小游戏')
if menu1 == nil then else
if menu1[1] == true then bcz() end
if menu1[2] == true then bcz3() end
if menu1[3] == true then HOME() end
end
GLWW=-1
end




function c8()
menu1 = gg.multiChoice({
'飞行+穿墙',
'功能未开发',
'返回上一页'},
nil,'一键配置')
if menu1 == nil then else
if menu1[1] == true then nb() end
if menu1[2] == true then nb2() end
if menu1[3] == true then HOME() end
end
GLWW=-1
end


function c9()
menu1 = gg.multiChoice({
'菲菲聊天机器人',
'返回上一页'},
nil,'聊天')
if menu1 == nil then else
if menu1[1] == true then kil() end
if menu1[2] == true then HOME() end
end
GLWW=-1
end


function c10()
menu1 = gg.multiChoice({
'随机动漫图',
'腿照图片',
'返回上一页'},
nil,'图片')
if menu1 == nil then else
if menu1[1] == true then ki1() end
if menu1[2] == true then ki2() end
if menu1[3] == true then HOME() end
end
GLWW=-1
end




function A()
menu1 = gg.choice({
'小型碰撞箱',
'中型碰撞箱',
'大型碰撞箱',
'防击退',
'碰撞箱',
'杀戮光环',
'返回上一页'},
2018,'战斗')
if menu1 == 1 then a1() end
if menu1 == 2 then a2() end
if menu1 == 3 then a3() end
if menu1 == 4 then a4() end
if menu1 == 5 then a5() end
if menu1 == 6 then a6() end
if menu1 == 7 then HOME() end
GLWW=-1
end



function D()
menu1 = gg.choice({
'关闭小型碰撞箱',
'关闭中型碰撞箱',
'关闭大型碰撞箱',
'关闭飞行',
'关闭穿墙',
'关闭加速',
'关闭头部旋转',
'关闭防击退',
'关闭船体motion',
'关闭假死',
'关闭除雨',
'关闭瞬移',
'关闭跨步',
'关闭激流',
'返回上一页'},
2018,'关闭功能')
if menu1 == 1 then d1() end
if menu1 == 2 then d2() end
if menu1 == 3 then d3() end
if menu1 == 4 then d4() end
if menu1 == 5 then d5() end
if menu1 == 6 then d6() end
if menu1 == 7 then d7() end
if menu1 == 8 then d8() end
if menu1 == 9 then d9() end
if menu1 == 10 then d10() end
if menu1 == 11 then d11() end
if menu1 == 12 then d12() end
if menu1 == 13 then d13() end
if menu1 == 14 then d14() end
if menu1 == 15 then HOME() end
GLWW=-1
end

function E()
menu1 = gg.choice({
'自定义加速',
'自定义虚空行走',
'防击退自定义',
'自定义船motion',
'返回上一页'},
2018,'自定义功能')
if menu1 == 1 then e1() end
if menu1 == 2 then e2() end
if menu1 == 3 then e3() end
if menu1 == 4 then e4() end
if menu1 == 5 then HOME() end
GLWW=-1
end


function c5()
    gg.setRanges(gg.REGION_BAD)
    local t = gg.multiChoice({'全局防封', '普通防封'},{[1] = false, [2] = false},  "测试一下有没有效果就是了"    )
    if t == nil then os.exit() end
    if t[1] then k1() end
    if t[2] then k2() end
FX1=0
end



function k1()
  gg.clearResults()
  gg.setRanges(gg.REGION_CODE_APP)
  gg.searchNumber(":salog", gg.TYPE_AUTO, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll('97',gg.TYPE_BYTE)
  gg.sleep(500)
  gg.setRanges(gg.REGION_C_ALLOC)
  gg.searchNumber(":salog", gg.TYPE_AUTO, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll('97',gg.TYPE_BYTE)
  gg.sleep(500)
  gg.setRanges(gg.REGION_C_ALLOC)
  gg.searchNumber(":salog", gg.TYPE_AUTO, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll('97',gg.TYPE_BYTE)
  gg.toast("全局防封开启成功")
end




function k2()
gg.setRanges(gg.REGION_C_ALLOC)
gg.searchNumber("70368744177664;288232579469934592", gg.TYPE_QWORD)
gg.refineNumber("70368744177664", gg.TYPE_QWORD)
gg.getResults(50000)
gg.editAll("288233678981562368", gg.TYPE_QWORD)
gg.clearResults()
gg.setRanges(16384)
gg.searchNumber("16384", gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0, -1)
gg.searchNumber("10000", gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0, -1)
gg.getResults(9999)
gg.editAll("16384", gg.TYPE_WORD)
gg.clearResults()
gg.setRanges(4)
gg.searchNumber("1.0F;1.0F;16777473", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
gg.searchNumber("16777473", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
gg.getResults(500)
gg.clearResults()
     gg.setRanges(16384)
     gg.searchNumber('16384',gg.TYPE_FLOAT,false,gg.SIGN_EQUAL,0, -1)
     gg.searchNumber('10000',gg.TYPE_FLOAT,false,gg.SIGN_EQUAL,0, -1)
     gg.getResults(9999)
     gg.editAll("16384",gg.TYPE_WORD)
     gg.clearResults()
gg.searchNumber("104436F;0~9999F;-90~-30B;-72B;-128~0B::900", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1, 0)gg.setVisible(false)
gg.setVisible(false)
gg.refineNumber("104436F;0~9999F;-90~-30B;-72B:33", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1, 0)gg.setVisible(false)
gg.processResume()gg.setVisible(false)
gg.sleep(100)gg.setVisible(false)
gg.setVisible(false)
gg.clearResults()
  gg.setRanges(gg.REGION_CODE_APP)
  gg.searchNumber(":salog", gg.TYPE_AUTO, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll('97',gg.TYPE_BYTE)
  gg.sleep(500)
  gg.setRanges(gg.REGION_C_ALLOC)
  gg.searchNumber(":salog", gg.TYPE_AUTO, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll('97',gg.TYPE_BYTE)
  gg.sleep(500)
  gg.setRanges(gg.REGION_C_ALLOC)
  gg.searchNumber(":salog", gg.TYPE_AUTO, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll('97',gg.TYPE_BYTE)
gg.toast("1.23防封开启成功")
end



function c11()
    n = os.date("%Y年")
    y = os.date("%m月")
    r = os.date("%d日")
    s = os.date("%H时")
    f = os.date("%M分")
SN = gg.choice({
 "作者:不会写什么昵称",
 "快手:没人明白什么",
 "QQ:3755300076",
 "kook:https://kook.vip/jcULe9",
 "QQ群:586826297",
  "我只是一个人开发的脚本"
},  nil, "当前时间:"..n..""..y..""..r..""..s..""..f.."")
if SN==1 then gg.copyText("不会写什么昵称")gg.sleep(300)gg.alert("已复制到剪贴板") end
if SN==2 then gg.copyText("没人明白什么")gg.sleep(300)gg.alert("已复制到剪贴板") end
if SN==3 then gg.copyText("3755300076")gg.sleep(300)gg.alert("已复制到剪贴板") end
if SN==4 then gg.copyText("https://kook.vip/jcULe9")gg.sleep(300)gg.alert("已复制到剪贴板") end
if SN==5 then gg.copyText("586826297")gg.sleep(300)gg.alert("已复制到剪贴板") end
end


function c2()
n = os.date("%Y年")
y = os.date("%m月")
r = os.date("%d日")
s = os.date("%H时")
f = os.date("%M分")
m = os.date("%S秒")
gg.alert("当前时间:"..n.."  "..y.."  "..r.."  "..s.."  "..f.."  "..m.."")
end

function c3()
SN = gg.choice({
 "叶建芬----330324197610243305",
 "左建军----132404197305117032",
 "邱燕冰----510130196409060027",
 "杨继----610422198301180018",
 "刘琳琳----210106198108120047",
 "张辉----210724198805010818",
}, 0, "身份证复制n点击之后就会复制到剪贴版")
if SN==1 then gg.copyText("叶建芬")gg.sleep(300)gg.copyText("330324197610243305")gg.sleep(100)gg.alert("已复制到剪贴板") end
if SN==2 then gg.copyText("左建军")gg.sleep(300)gg.copyText("132404197305117032")gg.sleep(100)gg.alert("已复制到剪贴板") end
if SN==3 then gg.copyText("邱燕冰")gg.sleep(300)gg.copyText("510130196409060027")gg.sleep(100)gg.alert("已复制到剪贴板") end
if SN==4 then gg.copyText("杨断")gg.sleep(300)gg.copyText("610422198301180018")gg.sleep(100)gg.alert("已复制到剪贴板") end
if SN==5 then gg.copyText("刘琳琳")gg.sleep(300)gg.copyText("210106198108120047")gg.sleep(100)gg.alert("已复制到剪贴板") end
if SN==6 then gg.copyText("张辉")gg.sleep(300)gg.copyText("210724198805010818")gg.sleep(100)gg.alert("已复制到剪贴板") end
end

function c4()
    vpn=gg.makeRequest("https://weather.mp.qq.com/?_nav_alpha=0&_nav_txtclr=oooooo&_nav_titleclr=oooooo&_nav_anim=true&asyncMode=1&adtag=h5page.ark_expose&city=%E4%B8%AD%E5%B1%B1-%E4%B8%AD%E5%B1%B1&adcode=2462769892").content
    xh,bb=vpn:match("%(Linux; U; (.-); (.-)%)")
    gg.toast("首先这是您的IP地址")
    gg.alert(gg.makeRequest("http://myip.ipip.net").content)
    gg.alert("您当前的手机为："..bb.."n手机版本："..xh.."")
  end

function bcz()
math.randomseed(os.time())
local target = math.random(1, 100)
local attempts = 0
local lastGuess = nil

gg.alert("🎯猜数字小游戏(1-100)\n请输入1-100之间的数字")

while true do
local input = gg.prompt({"请输入你的猜测"}, {""}, {"number"})

if not input then
gg.alert("游戏已退出")
break
end

local guess = tonumber(input[1])
attempts = attempts + 1

if not guess then
gg.alert("❌请输入有效的数字")
elseif guess < 1 or guess > 100 then
gg.alert("❌请输入1-100之间的数字")
elseif guess == target then
local resultText = "🎉恭喜！你猜对了！\n正确答案是：" .. target .. "\n用了 " .. attempts .. " 次尝试"
local copyChoice = gg.alert(resultText, "退出", "复制")
if copyChoice == 2 then
gg.copyText(resultText)
gg.alert("结果已复制到剪贴板")
end
break
elseif guess < target then
gg.alert("📈太低了！\n您当前猜测为："..guess.."\n\n再试一次吧！\n当前尝试次数："..attempts)
lastGuess = guess
else
gg.alert("📉太高了！\n您当前猜测为："..guess.."\n\n再试一次吧！\n当前尝试次数："..attempts)
lastGuess = guess
end
end
end


function bcz3()
local choices = {"✊", "✌️", "✋"}
local names = {"石头", "剪刀", "布"}
local player = gg.choice({
"✊ 石头",
"✌️ 剪刀", 
"✋ 布"
}, nil, "石头剪刀布游戏\n请选择你的出拳：")
if player == nil then
gg.alert("游戏取消")
return
end


local computer = math.random(1,3)
local message = "石头剪刀布游戏\n\n"
message = message.."👤你出了: "..choices[player].." "..names[player].."\n"
message = message.."💻电脑出了: "..choices[computer].." "..names[computer].."\n\n"
if player == computer then
message = message.."🤝平局，再来一局吧！"
elseif (player == 1 and computer == 2) or
(player == 2 and computer == 3) or
(player == 3 and computer == 1) then
message = message.."🎉恭喜，你赢了！"
else
message = message.."😞再接再厉，电脑赢了！"
end
gg.alert(message)
local playAgain = gg.choice({
"",
"❌退出游戏"
}, nil, "是否再玩一次？")
if playAgain == 1 then
KT()
end
end

function c7()
local frame_count = 0
local last_time = os.clock()
local fps = 0

-- 设置FPS更新的时间间隔（秒）
local update_interval = 1.0

-- 主循环
while true do
    -- 增加帧数
    frame_count = frame_count + 1

    -- 获取当前时间
    local current_time = os.clock()

    -- 计算时间间隔
    local elapsed_time = current_time - last_time

    -- 如果时间间隔大于等于设定的更新间隔，则计算FPS
    if elapsed_time >= update_interval then
        -- 计算FPS
        fps = frame_count / elapsed_time

        -- 打印FPS
        gg.toast(string.format("当前FPS: %.2f", fps))

        -- 重置计数器和时间
        frame_count = 0
        last_time = current_time
    end
    
    -- 这里可以插入你要执行的其他代码
    gg.sleep(10) -- 稍微休眠一下，避免过度占用资源
end
end


function nb()
local qmnb=
{
{['memory']=4},
{['name']='飞'},
{['value']=1028443341, ['type']=4},
{['lv']=3,['offset']=8, ['type']=4},
{['lv']=1036831949,['offset']=12, ['type']=4},
}
local qmxg=
{
{['value']=1,['offset']=-48,['type']=4,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.clearResults()
local qmnb=
{
{['memory']=4},
{['name']='穿墙'},
{['value']=1028443341, ['type']=4},
{['lv']=1036831949,['offset']=12, ['type']=4},
{['lv']=4,['offset']=544, ['type']=4},
}
local qmxg=
{
{['value']=-1,['offset']=48,['type']=4,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast("开启成功")
end

function nb2()
gg.toast("开启成功")
end


function kil()
					::B::
local aics = gg.prompt({'请输入问题:'},{},{'text'})
if aics == nil then print('已退出')
os.exit()
end
    local wt = aics[1]
local a=gg.makeRequest('http://fuhongweb.cn/api/api/ff.php?msg='..wt..'').content
      gg.alert('问题:'..wt..'\n回答:'..a)
 goto B
end


function ki1()
url="http://fuhongweb.cn/api/api/dm.php"
i=0
while true do
i=i+1
a=gg.makeRequest(url).content
io.open("/sdcard/动漫图"..i..""..".jpg","w") : write(gg.makeRequest(a).content)
gg.toast("秒获取\n下载完成\n第"..i.."张")
end
end


function ki2()
url="http://fuhongweb.cn/api/api/tu.php"
i=0
while true do
i=i+1
a=gg.makeRequest(url).content
io.open("/sdcard/腿照图"..i..""..".jpg","w") : write(gg.makeRequest(a).content)
gg.toast("秒获取\n下载完成\n第"..i.."张")
end
end





function F3()
W=gg.prompt({
"手上拿的附魔等级","所需附魔等级\n『等级支持32767~-32767』"}, {"0","32767"}, {"text","text"})
if W==nil then gg.alert("你取消了") 
else
gg.clearResults()
	FM=Xs({memory=4,
			value={1819700230,1819700230,W[1]},
			offset={0,0,32},
			flags={4,4,4}})
		for i=1,#FM do
		ADDR=FM[i]+32
	  gg.setValues({{address=ADDR, flags = 4, value = W[2]}})
		end 
		gg.toast("修改成功等级"..W[2])
end
end

function F4()
W=gg.prompt({
"输入当前属性『1~36』","请输入想要的附魔属性"}, {"0","0"}, {"text","text"})
if W==nil then gg.alert("你取消了") 
else
gg.clearResults()
	FMSX=Xs({memory=4,
			value={6580484,6580484,W[1]},
			offset={0,0,32},
			flags={4,4,4}})
		for i=1,#FMSX do
		ADDRSX=FMSX[i]+32
	  gg.setValues({{address=ADDRSX, flags = 4, value = W[2]}})
		end 
		end
end


function i1()
W=gg.prompt({
"输入需要的物品id\n面包261\n钓鱼竿391 弓300 合金剑596 合金头盔601 鞘翅556\n钻剑316 盾牌356 合金镐598 附魔书513 刷怪笼52\n青金矿21 青金块22 钻块57 合金块-270 重生石-272\n三叉戟538 盾牌356 小金人560 脑袋508 烈焰棒422\n附魔金苹果259 绿宝石块133 末影箱130"}, {"513"}, {"text"})
if W==nil then os.exit(print("你选择了取消")) end
  gg.clearResults()
  gg.setRanges(gg.REGION_C_ALLOC)
  gg.searchNumber("16,256;139", WORD, false, gg.SIGN_EQUAL, 0, -1)
  if gg.getResultCount() == 0 then
    gg.toast("修改失败")
   else
    gg.searchNumber("139",WORD , false, gg.SIGN_EQUAL, 0, -1)
    gg.getResults(1000)
    gg.editAll(W[1], WORD)
    gg.toast("围墙改物修改成功")
    gg.clearResults()
  end
end
function i2()
W=gg.prompt({
"输入需要的物品id\n面包261\n钓鱼竿391 弓300 合金剑596 合金头盔601 鞘翅556\n钻剑316 盾牌356 合金镐598 附魔书513 刷怪笼52\n青金矿21 青金块22 钻块57 合金块-270 重生石-272\n三叉戟538 盾牌356 小金人560 脑袋508 烈焰棒422\n附魔金苹果259 绿宝石块133 末影箱130"}, {"513"}, {"text"})
if W==nil then os.exit(print("你选择了取消")) end
  gg.clearResults()
  gg.setRanges(gg.REGION_C_ALLOC)
  gg.searchNumber("16,256;67", WORD, false, gg.SIGN_EQUAL, 0, -1)
  if gg.getResultCount() == 0 then
    gg.toast("修改失败")
   else
    gg.searchNumber("67",WORD , false, gg.SIGN_EQUAL, 0, -1)
    gg.getResults(1000)
    gg.editAll(W[1], WORD)
    gg.toast("楼梯改物修改成功")
    gg.clearResults()
  end
end
function i3()
W=gg.prompt({
"输入需要的物品id\n面包261\n钓鱼竿391 弓300 合金剑596 合金头盔601 鞘翅556\n钻剑316 盾牌356 合金镐598 附魔书513 刷怪笼52\n青金矿21 青金块22 钻块57 合金块-270 重生石-272\n三叉戟538 盾牌356 小金人560 脑袋508 烈焰棒422\n附魔金苹果259 绿宝石块133 末影箱130"}, {"513"}, {"text"})
if W==nil then os.exit(print("你选择了取消")) end
  gg.clearResults()
  gg.setRanges(gg.REGION_C_ALLOC)
  gg.searchNumber("16,256;44", WORD, false, gg.SIGN_EQUAL, 0, -1)
  if gg.getResultCount() == 0 then
    gg.toast("修改失败")
   else
    gg.searchNumber("44",WORD , false, gg.SIGN_EQUAL, 0, -1)
    gg.getResults(1000)
    gg.editAll(W[1], WORD)
    gg.toast("半砖改石头修改成功")
    gg.clearResults()
  end
end

function ta1()
  gg.clearResults()
  gg.setRanges(4)
  gg.searchNumber("1.0F;-128B;450W::", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.searchNumber("450", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll("466", gg.TYPE_WORD)
  gg.toast("成功")
  gg.clearResults()
end

function ta2()
  gg.clearResults()
  gg.setRanges(4)
  gg.searchNumber("1.0F;-128B;450W::", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.searchNumber("450", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll("90", gg.TYPE_WORD)
  gg.toast("成功")
  gg.clearResults()
end

function ta3()
  gg.clearResults()
  gg.setRanges(4)
  gg.searchNumber("1.0F;-128B;450W::", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.searchNumber("450", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll("119", gg.TYPE_WORD)
  gg.toast("成功")
  gg.clearResults()
end

function ta4()
  gg.clearResults()
  gg.setRanges(4)
  gg.searchNumber("1.0F;-128B;450W::", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.searchNumber("450", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll("10", gg.TYPE_WORD)
  gg.toast("成功")
  gg.clearResults()
end

function ta5()
  gg.clearResults()
  gg.setRanges(4)
  gg.searchNumber("1.0F;-128B;450W::", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.searchNumber("450", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll("259", gg.TYPE_WORD)
  gg.toast("成功")
  gg.clearResults()
end

function ta6()
  gg.clearResults()
  gg.setRanges(4)
  gg.searchNumber("1.0F;-128B;450W::", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.searchNumber("450", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll("46", gg.TYPE_WORD)
  gg.toast("成功")
  gg.clearResults()
end

function ta7()
  gg.clearResults()
  gg.setRanges(4)
  gg.searchNumber("1.0F;-128B;450W::", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.searchNumber("450", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll("57", gg.TYPE_WORD)
  gg.toast("成功")
  gg.clearResults()
end

function ta8()
  gg.clearResults()
  gg.setRanges(4)
  gg.searchNumber("1.0F;-128B;450W::", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.searchNumber("450", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll("7", gg.TYPE_WORD)
  gg.toast("成功")
  gg.clearResults()
end

function ta9()
  gg.clearResults()
  gg.setRanges(4)
  gg.searchNumber("1.0F;-128B;450W::", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.searchNumber("450", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll("-161", gg.TYPE_WORD)
  gg.toast("成功")
  gg.clearResults()
end

function ta10()
  gg.clearResults()
  gg.setRanges(4)
  gg.searchNumber("1.0F;-128B;450W::", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.searchNumber("450", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll("95", gg.TYPE_WORD)
  gg.toast("成功")
  gg.clearResults()
end

function ta11()
  gg.clearResults()
  gg.setRanges(4)
  gg.searchNumber("1.0F;-128B;450W::", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.searchNumber("450", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll("137", gg.TYPE_WORD)
  gg.toast("成功")
  gg.clearResults()
end

function ta12()
  gg.clearResults()
  gg.setRanges(4)
  gg.searchNumber("1.0F;-128B;450W::", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.searchNumber("450", gg.TYPE_WORD, false, gg.SIGN_EQUAL, 0, -1)
  gg.getResults(1000)
  gg.editAll("209", gg.TYPE_WORD)
  gg.toast("成功")
  gg.clearResults()
end


gg.clearResults()
gg.setRanges(16384)
gg.searchNumber('1,701,642,339', gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0,  -1)
gg.searchNumber('1,701,642,339', gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0,  -1)
gg.getResults(5000)
jg = gg.getResults(5000)
sl = gg.getResultCount()
for i = 1, sl do
    dzy = jg[i].address
    gg.addListItems( {
        [1] = {
            address = dzy,
            flags = gg.TYPE_DWORD,
            freeze = true,
            value = 256,
        } 
    })
end
print(sl)
gg.clearResults()
gg.setRanges(16384)
gg.searchNumber('3,670,080', gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0,  -1)
gg.searchNumber('3,670,080', gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0,  -1)
gg.getResults(5000)
jg = gg.getResults(5000)
sl = gg.getResultCount()
for i = 1, sl do
    dzy = jg[i].address
    gg.addListItems( {
        [1] = {
            address = dzy,
            flags = gg.TYPE_DWORD,
            freeze = true,
            value = 256,
        } 
    })
end
print(sl)
gg.clearResults()
gg.setRanges(16384)
gg.searchNumber('1,952,514,155', gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0,  -1)
gg.searchNumber('1,952,514,155', gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0,  -1)
gg.getResults(5000)
jg = gg.getResults(5000)
sl = gg.getResultCount()
for i = 1, sl do
    dzy = jg[i].address
    gg.addListItems( {
        [1] = {
            address = dzy,
            flags = gg.TYPE_DWORD,
            freeze = true,
            value = 256,
        } 
    })
end
print(sl)


function z1()
gg.clearResults()
	 gg.setRanges(4)
	 gg.searchNumber("20;20::17", gg.TYPE_FLOAT )
	 gg.searchNumber("20", gg.TYPE_FLOAT )
	 gg.getResults(100)
	 gg.editAll("0", gg.TYPE_FLOAT)
	 gg.toast("假死 开启成功")
	 gg.clearResults()
end

function d10()
gg.clearResults()
	 gg.setRanges(4)
	 gg.searchNumber("20;20::17", gg.TYPE_FLOAT )
	 gg.searchNumber("20", gg.TYPE_FLOAT )
	 gg.getResults(100)
	 gg.editAll("20", gg.TYPE_FLOAT)
	 gg.toast("假死 关闭成功")
	 gg.clearResults()
end
                        



function z2()
gg.clearResults()
	 gg.setRanges(4)
	 gg.searchNumber("925D;0.5;0.10000000149::13",16)
	 gg.searchNumber("0.5", 16 )
	 gg.getResults(10)
	 gg.editAll("0", 16)
	 gg.toast("除雨开启成功")
	 gg.clearResults()
end

function z3()
gg.setSpeed(3)
gg.toast('变速 ON')
end

function z4()
gg.setSpeed(1)
gg.toast('变速 OFF')
end

function z5()
gg.toast('功能未开发')
end

function x4()
gg.setRanges(gg.REGION_JAVA_HEAP | gg.REGION_C_HEAP | gg.REGION_C_ALLOC | gg.REGION_C_DATA | gg.REGION_C_BSS | gg.REGION_PPSSPP)
gg.searchNumber('-5', gg.TYPE_FLOAT)
gg.getResults(6666666666)
print('Replaced: ', gg.editAll('49.94', gg.TYPE_FLOAT))
gg.toast('断臂 开启成功')
end




function x1()
editData(
{
{["memory"] = gg.REGION_C_ALLOC},
{["name"] = "经验9999"},
{["value"] = 24791.0, ["type"] = F},
{["lv"] = 24791.0,["offset"] =12, ["type"] = F},
},
{
{["value"] = 9999,["offset"] =16, ["type"] = F,["freeze"] = false},
}
)
gg.clearResults()
end


function x2()
  gg.clearResults()
  gg.setRanges(gg.REGION_C_ALLOC)
  gg.searchNumber("16,256;205", WORD, false, gg.SIGN_EQUAL, 0, -1)
  if gg.getResultCount() == 0 then
    gg.toast("修改失败")
   else
    gg.searchNumber("205",WORD , false, gg.SIGN_EQUAL, 0, -1)
    gg.getResults(1000)
    gg.editAll("54", WORD)
    gg.toast("潜影盒改箱子修改成功")
    gg.clearResults()
  end
end

function x3()
  gg.clearResults()
  a = gg.prompt({
    "最高110,最低30\n我才不会告诉你在设置里可以调"
  }, {
    [1] = 30
  }, {
    [1] = "number"
  })[1]
  gg.setRanges(4)
  gg.searchNumber("30.0;110.0;60::21", gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0, -1)
  gg.searchNumber("30", gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0, -1)
  jg = gg.getResults(100)
  sl = gg.getResultCount()
  if sl > 50 then
    gg.clearResults()
    gg.alert("数据异常", "清除并退出")
    os.exit()
  end
  do
  do
  for _FORV_3_ = 1, sl do
    gg.setValues({
      {
        address = jg[_FORV_3_].address + 8,
        flags = gg.TYPE_FLOAT,
        value = a
      }
    })
  end
end
end
gg.toast("视野已修改成功\n共修改" .. sl .. "条数据")
gg.clearResults()
end

function x6()
local sb1=gg.prompt({
[1] = '请输入你想改的高度\n建议0.5-1.4'},{
[1] = 1},{
[1] = '0'})
if sb1 == nil then
else
sb=""..sb1[1]
if sb == "" then
else
gg.clearResults()
gg.clearResults()
        editData(
{
{["memory"] = gg.REGION_C_ALLOC},
{["name"] = "手臂高度"},
{["value"] = 1.62001001835, ["type"] = F},
{["lv"] = 0,["offset"] =4, ["type"] = D},
},
{
{["value"] = sb,["offset"] =0, ["type"] = F,["freeze"] = false},
}
)
gg.clearResults()
    end
    end
    end


function x7()
editData(
{
{["memory"] = gg.REGION_C_ALLOC},
{["name"] = "自杀光环"},
{["value"] = 1.62001001835, ["type"] = F},
{["lv"] = 0,["offset"] =4, ["type"] = D},
},
{
{["value"] = -99,["offset"] =0, ["type"] = F,["freeze"] = false},
}
)
gg.clearResults()
    end


function x9()
gg.setRanges(gg.REGION_C_ALLOC)
gg.searchNumber(" 1.5690510273 ", gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0.6)
gg.getResults(2500)
gg.editAll(" 999991119 ", gg.TYPE_FLOAT)
gg.clearResults()
gg.searchNumber(" -1.5690510273 ", gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0.6)
gg.getResults(2500)
gg.editAll(" -9999911199 ", gg.TYPE_FLOAT)
gg.clearResults()
gg.toast('头部旋转 开启成功')
end

function x10()
gg.toast('功能末开发')
end

function x11()
gg.toast('功能未开发')
end


function d7()
gg.setRanges(gg.REGION_C_ALLOC)
gg.searchNumber(" 999991119 ", gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0.6)
gg.getResults(2500)
gg.editAll("1.5690510273", gg.TYPE_FLOAT)
gg.clearResults()
gg.searchNumber(" -9999911199 ", gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0.6)
gg.getResults(2500)
gg.editAll(" -1.5690510273 ", gg.TYPE_FLOAT)
gg.clearResults()
gg.toast('头部旋转 关闭成功')
end



 
function d11()
	 gg.clearResults()
	 gg.setRanges(4)
	 gg.searchNumber("925D;0;0.10000000149::13", 16, false, gg.SIGN_EQUAL, 0, -1)
	 gg.searchNumber("0", 16, false, gg.SIGN_EQUAL, 0, -1)
	 gg.getResults(10)
	 gg.editAll("0.5", 16)
	 gg.toast("除雨恢复成功")
	 gg.clearResults()
end

function d12()
gg.searchNumber("1000", gg.TYPE_FLOAT)
gg.getResults(1000)
print('Replaced: ', gg.editAll("0.1", gg.TYPE_FLOAT))
gg.toast('瞬移 关闭成功')
end

function d13()
gg.searchNumber("999.555", gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0, -1, 0)
gg.processResume()
revert = gg.getResults(5000, nil, nil, nil, nil, nil, nil, nil, nil)
gg.editAll("0.5625", gg.TYPE_FLOAT)
gg.refineNumber("99999999999999", gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0, -1, 0)
gg.toast('跨步 关闭')
end

function d14()
local qmnb=
{
{['memory']=4},
{['name']='测试'},
{['value']=16973832, ['type']=4},
{['lv']=16973832,['offset']=0, ['type']=4},
{['lv']=16973832,['offset']=959295488, ['type']=4},
}
local qmxg=
{
{['value']=16973832,['offset']=0,['type']=4},
{['value']=16973832,['offset']=959295488,['type']=4},
}
xqmnb(qmnb,qmxg)
end


function e1()
A1 = gg.prompt({"『请输入你要的倍数』"}
,{[1]=0},{[1]="number"})[1]
local qmnb=
{
{['memory']=4},
{['name']='加速'},
{['value']=0.10000000149011612, ['type']=16},
{['lv']=3.4028234663852886E38,['offset']=-4, ['type']=16},
{['lv']=3.4028234663852886E38,['offset']=8, ['type']=16},
}
local qmxg=
{
{['value']=A1,['offset']=12,['type']=16,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast("修改成功")
end



function e2()
A1 = gg.prompt({"我来告诉你吧/开启修改会自动飞/关闭改1高跳"}
,{[1]=0},{[1]="number"})[1]
local qmnb=
{
{['memory']=4},
{['name']='虚空行走'},
{['value']=-0.0784, ['type']=16},
{['lv']=-0.07840000092983246,['offset']=0, ['type']=16},
}
local qmxg=
{
{['value']=A1,['offset']=0,['type']=16,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast("修改成功")
end




function e3()
A1 = gg.prompt({"『请输入你要的倍数』"}
,{[1]=0},{[1]="number"})[1]
local qmnb=
{
{['memory']=4},
{['name']='防击退'},
{['value']=0.019999999552965164, ['type']=16},
{['lv']=-1024.0,['offset']=376, ['type']=16},
{['lv']=2048.0,['offset']=584, ['type']=16},
}
local qmxg=
{
{['value']=A1,['offset']=-372,['type']=16,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast("修改成功")
end



function e4()
A1 = gg.prompt({"『请输入你要的倍数』"}
,{[1]=0},{[1]="number"})[1]
local qmnb=
{
{['memory']=4},
{['name']='船体motion'},
{['value']=-59.625, ['type']=16},
{['lv']=-59.625,['offset']=12, ['type']=16},
{['lv']=-0.03920000046491623,['offset']=24, ['type']=16},
}
local qmxg=
{
{['value']=A1,['offset']=24,['type']=16},
}
xqmnb(qmnb,qmxg)
gg.toast("修改成功")
end




function b1()
local qmnb=
{
{['memory']=4},
{['name']='飞'},
{['value']=1028443341, ['type']=4},
{['lv']=3,['offset']=8, ['type']=4},
{['lv']=1036831949,['offset']=12, ['type']=4},
}
local qmxg=
{
{['value']=1,['offset']=-48,['type']=4,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast("开启成功")
end



function b2()
local qmnb=
{
{['memory']=4},
{['name']='穿墙'},
{['value']=1028443341, ['type']=4},
{['lv']=1036831949,['offset']=12, ['type']=4},
{['lv']=4,['offset']=544, ['type']=4},
}
local qmxg=
{
{['value']=-1,['offset']=48,['type']=4,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast("开启成功")
end

function b3()
local qmnb=
{
{['memory']=4},
{['name']='加速'},
{['value']=0.10000000149011612, ['type']=16},
{['lv']=3.4028234663852886E38,['offset']=-4, ['type']=16},
{['lv']=3.4028234663852886E38,['offset']=8, ['type']=16},
}
local qmxg=
{
{['value']=1,['offset']=12,['type']=16,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast("开启成功")
end


function b4()
local qmnb=
{
{['memory']=4},
{['name']='船体motion'},
{['value']=-59.625, ['type']=16},
{['lv']=-59.625,['offset']=12, ['type']=16},
{['lv']=-0.03920000046491623,['offset']=24, ['type']=16},
}
local qmxg=
{
{['value']=1,['offset']=24,['type']=16},
}
xqmnb(qmnb,qmxg)
gg.toast("开启成功")
end


function b5()
local qmnb=
{
{['memory']=4},
{['name']='虚空行走'},
{['value']=-0.0784, ['type']=16},
{['lv']=-0.07840000092983246,['offset']=0, ['type']=16},
}
local qmxg=
{
{['value']=0,['offset']=0,['type']=16,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast('虚空行走 开启成功')
end


function b6()
gg.setRanges(gg.REGION_C_ALLOC)
gg.searchNumber("9 640 188 314", gg.TYPE_QWORD, false, gg.SIGN_EQUAL, 0, -1, 0)
revert = gg.getResults(5000, nil, nil, nil, nil, nil, nil, nil, nil)
gg.editAll("9666 088141", gg.TYPE_QWORD)
gg.toast('快速冲刺 开启成功')
end


function b8()
local qmnb=
{
{['memory']=4},
{['name']='平滑飞行'},
{['value']=-0.07840000092983246, ['type']=16},
{['lv']=-0.07840000092983246,['offset']=0, ['type']=16},
}
local qmxg=
{
{['value']=-0.07840000092983246,['offset']=0,['type']=16,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast('平滑飞行 开启成功')
end



function b9()
gg.searchNumber("0.5625", gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0, -1, 0)
gg.processResume()
revert = gg.getResults(5000, nil, nil, nil, nil, nil, nil, nil, nil)
gg.editAll("999.555", gg.TYPE_FLOAT)
gg.refineNumber("99999999999999", gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0, -1, 0)
gg.toast('跨步 开启成功')
end


function b10()
gg.toast('该功能未开发')
end

function b11()
     gg.clearResults()
     gg.searchNumber('0.1;0;3.4028235e38;0.1;1.1011996e36::', gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0, -1)
     gg.searchNumber('0.1', gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0, -1)
     gg.getResults(9999)
     gg.editAll('0.2', gg.TYPE_FLOAT)
     gg.toast("开启成功")
     gg.clearResults()
end


function b7()
gg.clearResults()
gg.searchNumber("0.1", gg.TYPE_FLOAT)
gg.getResults(1000)
print('Replaced: ', gg.editAll("1000", gg.TYPE_FLOAT))
gg.toast('瞬移 开启成功 ')
end



function a1()
gg.clearResults()
gg.setRanges(gg.REGION_C_ALLOC)
gg.searchNumber("0.6;1.8:5", FLOAT, false, gg.SIGN_EQUAL, 0, -1)
if gg.getResultCount() == 0 then
gg.toast("开启失败")
else
gg.searchNumber("0.6",FLOAT , false, gg.SIGN_EQUAL, 0, -1)
jg=gg.getResults(100)--设置冻结前100个代码
sl=gg.getResultCount() 
for i = 1, sl do
dzy=jg[i].address
gg.addListItems({[1] = {address = dzy,flags = FLOAT,freeze = true,value = "2.5"}})
end
gg.toast("小行碰撞箱开启成功")
gg.clearResults()
end
end


function a2()
gg.clearResults()
gg.setRanges(gg.REGION_C_ALLOC)
gg.searchNumber("0.6;1.8:5", FLOAT, false, gg.SIGN_EQUAL, 0, -1)
if gg.getResultCount() == 0 then
gg.toast("开启失败")
else
gg.searchNumber("0.6",FLOAT , false, gg.SIGN_EQUAL, 0, -1)
jg=gg.getResults(100)--设置冻结前100个代码
sl=gg.getResultCount() 
for i = 1, sl do
dzy=jg[i].address
gg.addListItems({[1] = {address = dzy,flags = FLOAT,freeze = true,value = "5"}})
end
gg.toast("中型碰撞箱开启成功")
gg.clearResults()
end
end



function a3()
gg.clearResults()
gg.setRanges(gg.REGION_C_ALLOC)
gg.searchNumber("0.6;1.8:5", FLOAT, false, gg.SIGN_EQUAL, 0, -1)
if gg.getResultCount() == 0 then
gg.toast("开启失败")
else
gg.searchNumber("0.6",FLOAT , false, gg.SIGN_EQUAL, 0, -1)
jg=gg.getResults(100)--设置冻结前100个代码
sl=gg.getResultCount() 
for i = 1, sl do
dzy=jg[i].address
gg.addListItems({[1] = {address = dzy,flags = FLOAT,freeze = true,value = "15"}})
end
gg.toast("超大碰撞箱开启成功")
gg.clearResults()
end
end

function a4()
local qmnb=
{
{['memory']=4},
{['name']='防击退'},
{['value']=0.019999999552965164, ['type']=16},
{['lv']=-1024.0,['offset']=376, ['type']=16},
{['lv']=2048.0,['offset']=584, ['type']=16},
}
local qmxg=
{
{['value']=1,['offset']=-372,['type']=16,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast("开启成功")
end

function a5()
editData(
{
{["memory"] = gg.REGION_C_ALLOC},
{["name"] = "碰撞箱"},
{["value"] = 4604480258364250522, ["type"] = Q},
{["lv"] = 4604480258364250522,["offset"] =0, ["type"] = Q},
},
{
{["value"] = 6,["offset"] =0, ["type"] = F,["freeze"] = false},
{["value"] = 6,["offset"] =4, ["type"] = F,["freeze"] = false},
}
)
gg.clearResults()
end

function a6()
gg.toast("蹲下开启,不蹲就用不了")
local qmnb=
{
{['memory']=4},
{['name']='测试'},
{['value']=524290, ['type']=4},
{['lv']=196616,['offset']=4, ['type']=4},
}
local qmxg=
{
{['value']=16973832,['offset']=4,['type']=4,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast("开启成功")
end


function c1()
gg.clearResults()
	 gg.setRanges(4)
	 gg.searchNumber("7497081D;0.6F;1.8F::", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, 0, -1)
	 gg.searchNumber("0.6", gg.TYPE_FLOAT, false, gg.SIGN_EQUAL, 0, -1)
	 jg=gg.getResults(40)
	 sl=gg.getResultCount()
	 a=sl-1--排除自身
	 gg.toast("附近有"..a.."个玩家")
end




function d1()
gg.clearResults()
gg.setRanges(gg.REGION_C_ALLOC)
gg.searchNumber("2.5;1.8:5", FLOAT, false, gg.SIGN_EQUAL, 0, -1)
if gg.getResultCount() == 0 then
gg.toast("开启失败")
else
gg.searchNumber("2.5",FLOAT , false, gg.SIGN_EQUAL, 0, -1)
jg=gg.getResults(100)--设置冻结前100个代码
sl=gg.getResultCount() 
for i = 1, sl do
dzy=jg[i].address
gg.addListItems({[1] = {address = dzy,flags = FLOAT,freeze = true,value = "0.6"}})
end
gg.toast("超大碰撞箱开启成功")
gg.clearResults()
end
end



function d2()
gg.clearResults()
gg.setRanges(gg.REGION_C_ALLOC)
gg.searchNumber("5;1.8:5", FLOAT, false, gg.SIGN_EQUAL, 0, -1)
if gg.getResultCount() == 0 then
gg.toast("开启失败")
else
gg.searchNumber("5",FLOAT , false, gg.SIGN_EQUAL, 0, -1)
jg=gg.getResults(100)--设置冻结前100个代码
sl=gg.getResultCount() 
for i = 1, sl do
dzy=jg[i].address
gg.addListItems({[1] = {address = dzy,flags = FLOAT,freeze = true,value = "0.6"}})
end
gg.toast("超大碰撞箱开启成功")
gg.clearResults()
end
end



function d3()
gg.clearResults()
gg.setRanges(gg.REGION_C_ALLOC)
gg.searchNumber("15;1.8:5", FLOAT, false, gg.SIGN_EQUAL, 0, -1)
if gg.getResultCount() == 0 then
gg.toast("开启失败")
else
gg.searchNumber("15",FLOAT , false, gg.SIGN_EQUAL, 0, -1)
jg=gg.getResults(100)--设置冻结前100个代码
sl=gg.getResultCount() 
for i = 1, sl do
dzy=jg[i].address
gg.addListItems({[1] = {address = dzy,flags = FLOAT,freeze = true,value = "0.6"}})
end
gg.toast("超大碰撞箱开启成功")
gg.clearResults()
end
end


function d4()
local qmnb=
{
{['memory']=4},
{['name']='飞行'},
{['value']=1028443341, ['type']=4},
{['lv']=3,['offset']=8, ['type']=4},
{['lv']=1036831949,['offset']=12, ['type']=4},
}
local qmxg=
{
{['value']=0,['offset']=-48,['type']=4,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast("关闭成功")
end



function d5()
local qmnb=
{
{['memory']=4},
{['name']='穿墙'},
{['value']=1028443341, ['type']=4},
{['lv']=1036831949,['offset']=12, ['type']=4},
{['lv']=4,['offset']=544, ['type']=4},
}
local qmxg=
{
{['value']=0,['offset']=48,['type']=4,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast("关闭成功")
end



function d6()
local qmnb=
{
{['memory']=4},
{['name']='加速'},
{['value']=0.10000000149011612, ['type']=16},
{['lv']=3.4028234663852886E38,['offset']=-4, ['type']=16},
{['lv']=3.4028234663852886E38,['offset']=8, ['type']=16},
}
local qmxg=
{
{['value']=0.1,['offset']=12,['type']=16,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast("关闭成功")
end





function d8()
local qmnb=
{
{['memory']=4},
{['name']='防击退'},
{['value']=0.019999999552965164, ['type']=16},
{['lv']=-1024.0,['offset']=376, ['type']=16},
{['lv']=2048.0,['offset']=584, ['type']=16},
}
local qmxg=
{
{['value']=0,['offset']=-372,['type']=16,['freeze']=true},
}
xqmnb(qmnb,qmxg)
gg.toast("关闭成功")
end



function d9()
local qmnb=
{
{['memory']=4},
{['name']='船体motion'},
{['value']=-59.625, ['type']=16},
{['lv']=-59.625,['offset']=12, ['type']=16},
{['lv']=-0.03920000046491623,['offset']=24, ['type']=16},
}
local qmxg=
{
{['value']=0,['offset']=24,['type']=16},
}
xqmnb(qmnb,qmxg)
gg.toast("关闭成功")
end


function Exit()
print("欢迎下次使用\n开发:不会写什么昵称")
local TimeConsuming = os.clock()
gg.sleep(1400)
local TimeConsuming = os.clock() - TimeConsuming
print('执行耗时:'..TimeConsuming..'s')
os.exit()
end



function HOME()
lw=1
Main()
end



cs = '我的世界中国版'
while(true)do
if gg.isVisible(true) then
XGCK=1
gg.setVisible(false)
end
gg.clearResults()
if XGCK==1 then
Main()
end
end


--严禁倒卖 纯属娱乐 
--开发:不会写什么昵称
--[[Welcome to Dluae]]
