import asyncio

HOST = "0.0.0.0"
PORT = 9001

args_dict = {}

def handle(line):
    cmd, _, args = line.partition(" ")
    if cmd == "PING":
        return "PONG"
    if cmd == "ECHO":
        return args
    if cmd == "SET":
        key, _, value = args.partition(" ")
        if not key or not value:
            return "ERR"
        args_dict[key] = value
        return "OK"
    if cmd == "GET":
        if not args:
            return "ERR"
        return args_dict.get(args, "NOT_FOUND")
    return "ERR"


async def handle_client(reader, writer):
    while True:
        # reader processes until the newline char
        data = await reader.readline()
        if not data:
            break
        line = data.decode().rstrip("\r\n")
        # writer processes the command and adds a newline char
        writer.write((handle(line) + "\n").encode())
        await writer.drain()
    writer.close()
    await writer.wait_closed()


async def main():
    asyncio.allow_reuse_address = True 
    server = await asyncio.start_server(handle_client, host=HOST, port=PORT)
    # when coroutine is cancelled, server stops working
    async with server:
        await server.serve_forever()

asyncio.run(main())

# netsec{0n3_l1n3_4t_4_t1m3_f3b03b55}