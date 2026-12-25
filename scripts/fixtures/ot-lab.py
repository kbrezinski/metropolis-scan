"""Simulated controller for a disposable local lab: Modbus 502, OPC UA 4840, DNP3 20000.

Uses independent open-source protocol libraries. Prints WRITE_ATTEMPT for any
Modbus write, so a test can prove none happened. Not a model of a real device.
"""
import asyncio

from asyncua import Server, ua
from pymodbus.datastore import ModbusSequentialDataBlock, ModbusServerContext, ModbusSlaveContext
from pymodbus.device import ModbusDeviceIdentification
from pymodbus.server import StartAsyncTcpServer
from pydnp3 import asiodnp3, asiopal, opendnp3

OUTSTATION, MASTER = 10, 1


class WatchedBlock(ModbusSequentialDataBlock):
    armed = False

    def setValues(self, address, values):
        if self.armed:
            print(f"WRITE_ATTEMPT modbus address={address} values={values}")
        super().setValues(address, values)


def dnp3_outstation():
    manager = asiodnp3.DNP3Manager(1, asiodnp3.ConsoleLogger().Create())
    channel = manager.AddTCPServer("lab", opendnp3.levels.NORMAL, asiopal.ChannelRetry().Default(), "0.0.0.0", 20000,
                                   asiodnp3.PrintingChannelListener().Create())
    config = asiodnp3.OutstationStackConfig(opendnp3.DatabaseSizes.AllTypes(1))
    config.link.LocalAddr, config.link.RemoteAddr = OUTSTATION, MASTER
    outstation = channel.AddOutstation("lab", opendnp3.SuccessCommandHandler.Create(),
                                       opendnp3.DefaultOutstationApplication.Create(), config)
    outstation.Enable()
    return manager, channel, outstation


async def opcua():
    server = Server()
    await server.init()
    server.set_endpoint("opc.tcp://0.0.0.0:4840")
    server.set_server_name("SIMULATED Water Plant OPC UA")
    server.set_security_policy([ua.SecurityPolicyType.NoSecurity])
    async with server:
        await asyncio.Event().wait()


async def modbus():
    identity = ModbusDeviceIdentification(info_name={
        "VendorName": "Schneider Electric", "ProductCode": "BMXP342020", "MajorMinorRevision": "3.20",
        "ProductName": "SIMULATED Modicon M340"})
    blocks = [WatchedBlock(0, [0] * 100) for _ in range(4)]
    WatchedBlock.armed = True
    store = ModbusSlaveContext(di=blocks[0], co=blocks[1], hr=blocks[2], ir=blocks[3])
    await StartAsyncTcpServer(context=ModbusServerContext(slaves=store, single=True), identity=identity, address=("0.0.0.0", 502))


async def main():
    keep = dnp3_outstation()
    print("OT lab ready")
    await asyncio.gather(opcua(), modbus())
    del keep

if __name__ == "__main__":
    asyncio.run(main())
