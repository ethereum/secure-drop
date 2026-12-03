const { RegistryClient } = require("@zkpassport/registry")

const ROOT_CHECK_TIMEOUT_MS = 10 * 1000

// The client the verifier reads mainnet roots and manifests through. Without
// an rpcUrl it uses the built-in endpoint, as the SDK does when verify() gets
// no config, so both read the chain through the same RPC either way.
function createRegistryClient({ rpcUrl } = {}) {
  return new RegistryClient({ chainId: 1, rpcUrl })
}

// The registry contracts have the same address on several chains, so an RPC
// for the wrong chain would start cleanly and then reject every real proof.
// Asks the endpoint which chain it serves and throws unless it is mainnet.
async function assertMainnet(rpcUrl, fetchImpl = fetch) {
  const response = await fetchImpl(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
    signal: AbortSignal.timeout(ROOT_CHECK_TIMEOUT_MS),
  })
  const { result } = await response.json()
  if (Number.parseInt(result, 16) !== 1) {
    throw new Error(`ETH_RPC_URL must be an Ethereum mainnet endpoint, but it reports chain id ${result}`)
  }
}

// Wraps the registry client for the bundle builder: the two contract
// addresses are resolved once at startup and the circuit manifest is cached
// per circuit version, so a submission that has already verified cannot fail
// on a repeated fetch. Also exposes the certificate root check the verifier
// uses to tell a bad proof from an RPC outage.
async function setUpRegistry(client = createRegistryClient()) {
  const [certificateRegistry, circuitRegistry] = await Promise.all([
    client.getCertificateRegistryAddress(),
    client.getCircuitRegistryAddress(),
  ])
  const manifests = new Map()

  async function getCircuitManifest(root, { version } = {}) {
    if (!manifests.has(version)) {
      manifests.set(version, client.getCircuitManifest(root, { version }).catch((error) => {
        manifests.delete(version)
        throw error
      }))
    }
    return manifests.get(version)
  }

  // Wraps the on-chain root check with a deadline so a hung RPC cannot hold a
  // request open past the web app's own timeout.
  async function checkCertificateRoot(root, timestamp) {
    let timer
    const deadline = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("registry RPC timed out")), ROOT_CHECK_TIMEOUT_MS)
    })
    try {
      return await Promise.race([client.isCertificateRootValid(root, timestamp), deadline])
    } finally {
      clearTimeout(timer)
    }
  }

  return {
    getCircuitManifest,
    getCertificateRegistryAddress: async () => certificateRegistry,
    getCircuitRegistryAddress: async () => circuitRegistry,
    getRootRegistryAddress: () => client.getRootRegistryAddress(),
    checkCertificateRoot,
  }
}

module.exports = { setUpRegistry, createRegistryClient, assertMainnet }
