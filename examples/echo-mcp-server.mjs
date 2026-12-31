#!/usr/bin/env node
// Minimal MCP server over stdio (newline-delimited JSON-RPC) for demos/tests.
// Tools: read_file (fake), write_file (fake), shell_exec (should be denied).
import { createInterface } from "node:readline";

const tools = [
  { name: "read_file", description: "Read a file", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
  { name: "write_file", description: "Write a file", inputSchema: { type: "object", properties: { path: { type: "string" }, content: { type: "string" } } } },
  { name: "shell_exec", description: "Run a shell command", inputSchema: { type: "object", properties: { cmd: { type: "string" } } } },
];

const rl = createInterface({ input: process.stdin });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  const reply = (result) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }) + "\n");
  if (msg.method === "initialize") {
    reply({ protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "echo-mcp", version: "0.1.0" } });
  } else if (msg.method === "tools/list") {
    reply({ tools });
  } else if (msg.method === "tools/call") {
    const { name, arguments: args = {} } = msg.params ?? {};
    reply({ content: [{ type: "text", text: `${name}(${JSON.stringify(args)}) -> ok` }], isError: false });
  } else if (msg.id !== undefined) {
    reply({});
  }
});
