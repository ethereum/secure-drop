const { test } = require("node:test")
const assert = require("node:assert/strict")
const { setUpRegistry, createRegistryClient, assertMainnet } = require("../src/registry")

function fakeClient({ rootAnswer = true, rootDelayMs = 0 } = {}) {
  const calls = { manifest: 0, addresses: 0, roots: [] }
  return {
    calls,
    async isCertificateRootValid(root, timestamp) {
      calls.roots.push({ root, timestamp })
      await new Promise((r) => setTimeout(r, rootDelayMs))
      if (rootAnswer instanceof Error) throw rootAnswer
      return rootAnswer
    },
    async getCertificateRegistryAddress() { calls.addresses++; return "0xcert" },
    async getCircuitRegistryAddress() { calls.addresses++; return "0xcirc" },
    getRootRegistryAddress() { return "0xroot" },
    async getCircuitManifest(root, { version }) { calls.manifest++; if (version === "9.9.9") throw new Error("404"); return { version, root: "0xr", circuits: {} } },
  }
}

test("addresses resolve once and manifests are cached per version", async () => {
  const client = fakeClient()
  const registry = await setUpRegistry(client)
  assert.equal(client.calls.addresses, 2)
  assert.equal(await registry.getCertificateRegistryAddress(), "0xcert")
  assert.equal(await registry.getCircuitRegistryAddress(), "0xcirc")
  assert.equal(registry.getRootRegistryAddress(), "0xroot")
  assert.equal(client.calls.addresses, 2)

  const a = await registry.getCircuitManifest(undefined, { version: "1.0.0" })
  const b = await registry.getCircuitManifest(undefined, { version: "1.0.0" })
  await registry.getCircuitManifest(undefined, { version: "1.1.0" })
  assert.equal(a, b)
  assert.equal(client.calls.manifest, 2)

  await assert.rejects(registry.getCircuitManifest(undefined, { version: "9.9.9" }), /404/)
  await assert.rejects(registry.getCircuitManifest(undefined, { version: "9.9.9" }), /404/)
  assert.equal(client.calls.manifest, 4, "a failed fetch is not cached")
})

test("the root check passes through answers and errors", async () => {
  const client = fakeClient({ rootAnswer: false })
  const registry = await setUpRegistry(client)
  assert.equal(await registry.checkCertificateRoot("0xabc", 1700000000), false)
  assert.deepEqual(client.calls.roots, [{ root: "0xabc", timestamp: 1700000000 }])
  await assert.rejects((await setUpRegistry(fakeClient({ rootAnswer: new Error("rpc down") }))).checkCertificateRoot("0x1", 1), /rpc down/)
})

// Where a client sends its chain reads, found by answering them ourselves
// instead of reading the client's private fields, which change between releases.
async function endpointsUsedBy(client) {
  const urls = []
  const realFetch = globalThis.fetch
  globalThis.fetch = async (url) => {
    urls.push(String(url))
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }), { status: 200 })
  }
  try {
    await client.isCertificateRootValid("0x" + "00".repeat(32), 1700000000).catch(() => {})
  } finally {
    globalThis.fetch = realFetch
  }
  return urls
}

test("the registry client reads mainnet through the configured RPC, or the built-in one", async () => {
  const own = await endpointsUsedBy(createRegistryClient({ rpcUrl: "https://rpc.example/v1/secret" }))
  assert.ok(own.length > 0)
  assert.ok(own.every((url) => url === "https://rpc.example/v1/secret"), "with our RPC set, nothing else is contacted")
  const builtIn = await endpointsUsedBy(createRegistryClient())
  assert.ok(builtIn.length > 0)
  assert.ok(builtIn.every((url) => /^https:\/\//.test(url) && !url.includes("rpc.example")))
})

test("an RPC that is not Ethereum mainnet is refused at startup", async () => {
  const answering = (result) => async () => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }))
  await assertMainnet("https://rpc.example", answering("0x1"))
  await assert.rejects(assertMainnet("https://rpc.example", answering("0xaa36a7")), /mainnet/) // Sepolia
  await assert.rejects(assertMainnet("https://rpc.example", answering(undefined)), /mainnet/)
})
