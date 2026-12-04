const { test } = require("node:test")
const assert = require("node:assert/strict")
const { fieldsBlock, buildBundle, buildFailureBundle, formatTimestamp, BUNDLE_FORMAT, FAILURE_FORMAT } = require("../src/bundle")
const { settings, proofDate, certificateRoot, sampleProofs, expectedFields } = require("./fixtures")

const verifiedAt = new Date("2026-09-05T14:03:22Z")
const proofs = sampleProofs()

const manifest = {
  version: "1.0.0",
  root: "0xmanifestroot",
  circuits: Object.fromEntries(proofs.map((p) => [p.name, { hash: `0xhash-${p.name}`, size: 1 }])),
}

const fakeRegistry = {
  async getCircuitManifest(root, { version }) {
    assert.equal(root, undefined)
    assert.equal(version, "1.0.0")
    return manifest
  },
  async getPackagedCircuit() {
    throw new Error("the bundle must not download packaged circuits")
  },
  async getCertificateRegistryAddress() { return "0xcert" },
  async getCircuitRegistryAddress() { return "0xcirc" },
  getRootRegistryAddress() { return "0xroot" },
}

test("timestamp format", () => {
  assert.equal(formatTimestamp(verifiedAt), "2026-09-05 14:03 UTC")
})

test("fields block reads as specified", () => {
  const block = fieldsBlock({ fields: expectedFields, identifier: "legal:2026:09:05:14:03:22:4821", reference: "FY26-1234", verifiedAt, facematch: "strict" })
  assert.deepEqual(block.split("\n"), [
    "Passport fields verified with zkPassport",
    "Submission:       legal:2026:09:05:14:03:22:4821",
    "Reference:        FY26-1234",
    "Verified at:      2026-09-05 14:03 UTC",
    "FaceMatch:        strict",
    "",
    "Full name:        JANE ANN DOE",
    "First name:       JANE",
    "Last name:        DOE",
    "Date of birth:    1990-05-17",
    "Nationality:      IRL",
    "Gender:           female",
    "Passport number:  P12345678",
    "Expiry date:      2031-01-02",
    "Issuing country:  IRL",
    "Document type:    passport",
    "",
    "passport-proof-bundle.json.pgp, attached to the same email, holds the proof",
    "and the data needed to verify it again.",
  ])
  assert.match(fieldsBlock({ fields: expectedFields, identifier: "x", reference: "", verifiedAt, facematch: "off" }), /Reference: +\(none\)/)
  assert.match(fieldsBlock({ fields: { ...expectedFields, firstname: "" }, identifier: "x", reference: "", verifiedAt, facematch: "off" }), /First name: +\(none\)/)
})

test("bundle records what the proof says and what verified it", async () => {
  const expectedQuery = { fullname: { disclose: true } }
  const queryResult = { fullname: { disclose: { result: "JANE ANN DOE" } } }
  const bundle = await buildBundle({
    proofs, queryResult, expectedQuery, identifier: "legal:2026:09:05:14:03:22:4821", reference: "FY26-1234", verifiedAt, config: settings, registryClient: fakeRegistry,
  })

  assert.equal(bundle.format, BUNDLE_FORMAT)
  assert.equal(bundle.verifiedAt, "2026-09-05T14:03:22.000Z")
  assert.equal(bundle.proofDate, proofDate.toISOString())
  assert.deepEqual(bundle.submission, { identifier: "legal:2026:09:05:14:03:22:4821", reference: "FY26-1234" })
  assert.deepEqual(bundle.binding, { domain: settings.domain, scope: "ef-onboarding", facematch: "strict", validitySeconds: 604800, chainId: 1 })
  assert.equal(bundle.query, expectedQuery)
  assert.equal(bundle.queryResult, queryResult)
  assert.equal(bundle.proofs, proofs)

  // Whatever versions are installed, and whatever the SDK calls its proving
  // libraries, the bundle records them; no version numbers are pinned here.
  const installed = (name) => JSON.parse(require("node:fs").readFileSync(require("node:path").join(__dirname, "..", "node_modules", name, "package.json"), "utf8"))
  const provingLibraries = Object.keys(installed("@zkpassport/sdk").dependencies).filter((name) => name.includes("bb.js"))
  assert.ok(provingLibraries.length > 0, "the SDK depends on at least one proving library")
  for (const name of ["@zkpassport/sdk", "@zkpassport/registry", "@zkpassport/utils", ...provingLibraries]) {
    assert.equal(bundle.software[name], installed(name).version)
  }
  assert.ok(!("verifiedWith" in bundle.software))
  assert.equal(bundle.software.circuitVersion, "1.0.0")
  assert.equal(bundle.software["secure-drop-verifier"], "abc1234")

  assert.deepEqual(bundle.artifacts.certificateRegistry, {
    root: "0x" + certificateRoot.toString(16).padStart(64, "0"), validAt: bundle.proofDate, chainId: 1, contract: "0xcert",
  })
  assert.deepEqual(bundle.artifacts.circuitRegistry, { root: "0xmanifestroot", chainId: 1, contract: "0xcirc" })
  assert.equal(bundle.artifacts.rootRegistry, "0xroot")
  assert.equal(bundle.artifacts.circuitManifest, manifest)

  assert.deepEqual(Object.keys(bundle.artifacts.circuits).sort(), proofs.map((p) => p.name).sort())
  const fm = "facematch_ios_rk_ecdsa_ik_count_1_ik_ecdsa_p256_sha256"
  assert.deepEqual(bundle.artifacts.circuits[fm], { circuitHash: `0xhash-${fm}`, vkeyHash: `0xvk-${fm}` })
  assert.equal(bundle.artifacts.verificationKeys, undefined)

  const json = JSON.stringify(bundle)
  assert.ok(json.length < 1024 * 1024)
  assert.deepEqual(JSON.parse(json).submission, bundle.submission)
})

test("failure bundle carries the stage, the reasons and the request, and tolerates garbage", () => {
  const diagnostics = { stage: "sdk", reasons: ["The proof comes from a different domain than the one expected"], queryResultErrors: { scope: {} }, rootCheck: { valid: false } }
  const failure = buildFailureBundle({ proofs, queryResult: { a: 1 }, expectedQuery: { fullname: { disclose: true } }, identifier: "legal:x", reference: "", verifiedAt, config: settings, diagnostics })
  assert.equal(failure.format, FAILURE_FORMAT)
  assert.equal(failure.verifiedAt, "2026-09-05T14:03:22.000Z")
  assert.equal(failure.stage, "sdk")
  assert.deepEqual(failure.reasons, diagnostics.reasons)
  assert.deepEqual(failure.queryResultErrors, { scope: {} })
  assert.deepEqual(failure.rootCheck, { valid: false })
  assert.deepEqual(failure.binding, { domain: settings.domain, scope: "ef-onboarding", facematch: "strict", validitySeconds: 604800, chainId: 1 })
  assert.equal(failure.software.circuitVersion, "1.0.0")
  assert.equal(failure.software["secure-drop-verifier"], "abc1234")
  assert.equal(failure.proofs, proofs)
  assert.deepEqual(failure.queryResult, { a: 1 })
  assert.equal(failure.request.replayable, true)
  assert.deepEqual(failure.request.proofs, proofs.map((p) => p.name))
  assert.match(failure.notes, /replay/)

  // A request that failed the shape checks may not even be an array of proofs;
  // it is described, not carried, so garbage cannot become a multi-MB attachment.
  const garbage = buildFailureBundle({ proofs: "nope", queryResult: null, expectedQuery: {}, identifier: "legal:y", reference: "", verifiedAt, config: settings, diagnostics: { stage: "shape", reasons: ["the request does not contain exactly the proof set our query produces"] } })
  assert.equal(garbage.stage, "shape")
  assert.equal(garbage.software.circuitVersion, null)
  assert.equal(garbage.queryResultErrors, null)
  assert.deepEqual(garbage.request, { replayable: false, proofs: "string" })
  assert.equal(garbage.proofs, undefined)
  assert.equal(garbage.queryResult, undefined)
  const huge = buildFailureBundle({ proofs: [{ ...proofs[0], proof: "ab".repeat(600 * 1024) }], queryResult: {}, expectedQuery: {}, identifier: "legal:z", reference: "", verifiedAt, config: settings, diagnostics: { stage: "shape", reasons: ["x"] } })
  assert.equal(huge.request.replayable, false)
  assert.equal(huge.proofs, undefined)
})

test("refuses to bundle a proof set that would not verify", async () => {
  await assert.rejects(
    buildBundle({ proofs: proofs.slice(0, 4), queryResult: {}, expectedQuery: {}, identifier: "x", reference: "", verifiedAt, config: settings, registryClient: fakeRegistry }),
    /did not pass/,
  )
})
