local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"
local table = require "table"

description = [[
Identifies an OPC UA server and lists the security it offers. Uses only the
discovery exchange every client performs before login: Hello, an unsecured
discovery channel, and GetEndpoints. No session is created, no credentials are
sent, and no node is browsed, read, written or called.

An endpoint offering "None" or "Anonymous" shows what the server offers, not
what an anonymous user can do.
]]

---
-- @usage nmap -sT -Pn -p 4840 --script opcua-info <host>
-- @output
-- 4840/tcp open  opcua-tcp
-- | opcua-info:
-- |   Application: Example Server
-- |   Product URI: urn:example:server
-- |   Endpoints:
-- |_    opc.tcp://plc:4840 | None | None | Anonymous, UserName

author = "Metropolis Scan"
license = "GNU AGPLv3"
categories = {"discovery", "safe"}

portrule = shortport.port_or_service({4840}, {"opcua-tcp", "opc-ua"}, "tcp")

local MODES = { [0] = "Invalid", [1] = "None", [2] = "Sign", [3] = "SignAndEncrypt" }
local TOKENS = { [0] = "Anonymous", [1] = "UserName", [2] = "Certificate", [3] = "IssuedToken" }
-- Our own advertised receive limits; replies beyond them are refused, not cut.
local BUFFER, MAX_MESSAGE = 65536, 1048576
local NULL = "\xFF\xFF\xFF\xFF"

local function str(s) return string.pack("<s4", s) end

local function recv_message(socket, expected)
  local ok, data = socket:receive_buf(function(buffer)
    if #buffer < 8 then return nil end
    local size = string.unpack("<I4", buffer, 5)
    if size < 8 or size > BUFFER then return #buffer, #buffer end
    if #buffer >= size then return size, size end
  end, true)
  if not ok then return nil, "no reply" end
  if #data < 8 then return nil, "not an OPC UA reply" end
  local kind, chunk, size = data:sub(1, 3), data:sub(4, 4), string.unpack("<I4", data, 5)
  return kind, chunk, data
end

local function request_header(handle)
  -- null token, no timestamp, handle, no diagnostics, null audit id, 5s hint, null extension
  return "\0\0" .. string.pack("<i8I4I4", 0, handle, 0) .. NULL .. string.pack("<I4", 5000) .. "\0\0\0"
end

local Reader = {}
Reader.__index = Reader
function Reader:get(fmt)
  local value
  value, self.at = string.unpack(fmt, self.data, self.at)
  return value
end
function Reader:str()
  local n = self:get("<i4")
  if n <= 0 then return nil end
  if self.at + n - 1 > #self.data then error("short string") end
  local s = self.data:sub(self.at, self.at + n - 1)
  self.at = self.at + n
  return s
end
function Reader:localized()
  local mask, text = self:get("B"), nil
  if mask & 1 ~= 0 then self:str() end
  if mask & 2 ~= 0 then text = self:str() end
  return text
end
function Reader:nodeid()
  local kind = self:get("B") & 0x3F
  if kind == 0 then return self:get("B")
  elseif kind == 1 then self:get("B"); return self:get("<I2")
  elseif kind == 2 then self:get("<I2"); return self:get("<I4")
  end
  error("unexpected node id")
end
function Reader:count()
  local n = self:get("<i4")
  if n > 1000 then error("implausible array") end
  return n
end
function Reader:strings()
  local list = {}
  for _ = 1, self:count() do list[#list + 1] = self:str() end
  return list
end
function Reader:diagnostic()
  local mask = self:get("B")
  for _, bit in ipairs({1, 2, 4, 8}) do if mask & bit ~= 0 then self:get("<i4") end end
  if mask & 16 ~= 0 then self:str() end
  if mask & 32 ~= 0 then self:get("<I4") end
  if mask & 64 ~= 0 then self:diagnostic() end
end
function Reader:response_header()
  self:get("<i8"); self:get("<I4")
  local result = self:get("<I4")
  self:diagnostic(); self:strings()
  self:nodeid()
  if self:get("B") ~= 0 then self:str() end
  return result
end

local function parse_channel(data)
  local r = setmetatable({ data = data, at = 13 }, Reader)
  r:str(); r:str(); r:str()
  r:get("<I4"); r:get("<I4")
  if r:nodeid() ~= 449 then error("channel refused") end
  if r:response_header() ~= 0 then error("channel refused") end
  r:get("<I4")
  return r:get("<I4"), r:get("<I4")
end

local function parse_endpoints(body)
  local r = setmetatable({ data = body, at = 1 }, Reader)
  if r:nodeid() ~= 431 then error("discovery refused") end
  if r:response_header() ~= 0 then error("discovery refused") end
  local application, product, list = nil, nil, {}
  for _ = 1, r:count() do
    local url = r:str()
    r:str()
    local uri = r:str()
    application = r:localized() or application
    product = uri or product
    r:get("<I4"); r:str(); r:str(); r:strings()
    r:str()
    local mode, policy = r:get("<I4"), r:str() or "?"
    local tokens, seen = {}, {}
    for _ = 1, r:count() do
      r:str()
      local kind = r:get("<I4")
      r:str(); r:str(); r:str()
      local name = TOKENS[kind] or ("token " .. kind)
      if not seen[name] then seen[name] = true; tokens[#tokens + 1] = name end
    end
    r:str(); r:get("B")
    list[#list + 1] = ("%s | %s | %s | %s"):format(url or "?", MODES[mode] or mode, policy:match("#(.+)$") or policy, table.concat(tokens, ", "))
  end
  return application, product, list
end

local function discover(socket, url)
  local hello = string.pack("<I4I4I4I4I4", 0, BUFFER, BUFFER, MAX_MESSAGE, 0) .. str(url)
  if not socket:send("HELF" .. string.pack("<I4", 8 + #hello) .. hello) then return nil, "send failed" end
  local kind, detail = recv_message(socket)
  if kind == "ERR" then return true, "server refused the Hello" end
  if kind ~= "ACK" then return nil, detail end

  local body = str("http://opcfoundation.org/UA/SecurityPolicy#None") .. NULL .. NULL
    .. string.pack("<I4I4", 1, 1) .. "\1\0" .. string.pack("<I2", 446) .. request_header(1)
    .. string.pack("<I4I4I4", 0, 0, 1) .. NULL .. string.pack("<I4", 60000)
  socket:send("OPNF" .. string.pack("<I4I4", 12 + #body, 0) .. body)
  local opened, _, data = recv_message(socket)
  if opened ~= "OPN" then return true, "server did not open an unsecured discovery channel" end
  local ok, channel, token = pcall(parse_channel, data)
  if not ok then return true, "server did not open an unsecured discovery channel" end

  body = string.pack("<I4I4I4I4", channel, token, 2, 2) .. "\1\0" .. string.pack("<I2", 428)
    .. request_header(2) .. str(url) .. NULL .. NULL
  socket:send("MSGF" .. string.pack("<I4", 8 + #body) .. body)
  local parts, total = {}, 0
  repeat
    local message, chunk, packet = recv_message(socket)
    if message ~= "MSG" or chunk == "A" then return true, "endpoint list was not returned" end
    parts[#parts + 1] = packet:sub(25)
    total = total + #packet
    if total > MAX_MESSAGE then return true, "endpoint list exceeds 1 MiB" end
  until chunk == "F"

  body = string.pack("<I4I4I4I4", channel, token, 3, 3) .. "\1\0" .. string.pack("<I2", 452) .. request_header(3)
  socket:send("CLOF" .. string.pack("<I4", 8 + #body) .. body)

  local parsed, application, product, list = pcall(parse_endpoints, table.concat(parts))
  if not parsed then return true, "endpoint list could not be read" end
  return true, nil, application, product, list
end

action = function(host, port)
  local socket = nmap.new_socket()
  socket:set_timeout(5000)
  if not socket:connect(host, port) then return nil end
  local address = host.ip:find(":", 1, true) and ("[" .. host.ip .. "]") or host.ip
  local confirmed, problem, application, product, list = discover(socket, ("opc.tcp://%s:%d"):format(address, port.number))
  socket:close()
  if not confirmed then return nil end
  port.version.name = "opcua-tcp"
  if application then port.version.product = application end
  nmap.set_port_version(host, port)
  local out = stdnse.output_table()
  if problem then
    out["OPC UA"] = "confirmed; " .. problem
    return out
  end
  out["Application"] = application
  out["Product URI"] = product
  out["Endpoints"] = list
  return out
end
