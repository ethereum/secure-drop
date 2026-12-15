// Moves the verifier to a zkPassport SDK release: pins the SDK and the exact
// registry and utils versions that release itself depends on, installs them,
// and rebuilds the browser copy, which must be the same version. Run from
// verifier/, then run the tests:
//   npm run update:zkpassport            the latest stable release, if newer
//   npm run update:zkpassport -- 0.22.1  exactly this release
// The scheduled workflow in .github/workflows runs this same script.
const fs = require("node:fs")
const path = require("node:path")
const { execFileSync } = require("node:child_process")

const root = path.join(__dirname, "..")
const manifestPath = path.join(root, "package.json")
const SDK = "@zkpassport/sdk"
// Used directly by the verifier, so they must be the very versions the SDK
// brings, or two copies of the same package would disagree.
const FOLLOWERS = ["@zkpassport/registry", "@zkpassport/utils"]
const EXACT_VERSION = /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/

function npmView(spec, field) {
  return JSON.parse(execFileSync("npm", ["view", spec, field, "--json"], { cwd: root, encoding: "utf8" }))
}

function run(command, args) {
  execFileSync(command, args, { cwd: root, stdio: "inherit" })
}

// Whether exact version a is newer than b. A pre-release sorts before its
// release, so a pinned beta is not "updated" to an older stable release.
function isNewer(a, b) {
  const parse = (version) => {
    const [core, pre] = version.split(/-(.+)/)
    return { parts: core.split(".").map(Number), pre }
  }
  const x = parse(a)
  const y = parse(b)
  for (let i = 0; i < 3; i++) {
    if (x.parts[i] !== y.parts[i]) return x.parts[i] > y.parts[i]
  }
  return !x.pre && Boolean(y.pre)
}

// For the workflow: step outputs, when run under GitHub Actions.
function report(values) {
  if (!process.env.GITHUB_OUTPUT) return
  fs.appendFileSync(process.env.GITHUB_OUTPUT, Object.entries(values).map(([key, value]) => `${key}=${value}\n`).join(""))
}

function main() {
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"))
  const from = manifest.dependencies[SDK]
  const requested = process.argv[2]
  const to = requested || npmView(SDK, "dist-tags.latest")
  if (!EXACT_VERSION.test(to)) throw new Error(`"${to}" is not an exact version`)

  if (to === from || (!requested && !isNewer(to, from))) {
    console.log(`${SDK} stays at ${from}${to === from ? "" : `; the latest stable release is ${to}`}`)
    report({ changed: false, from, to: from })
    return
  }

  const sdkDependencies = npmView(`${SDK}@${to}`, "dependencies")
  const pins = { [SDK]: to }
  for (const name of FOLLOWERS) {
    const version = sdkDependencies?.[name]
    if (!EXACT_VERSION.test(version || "")) throw new Error(`${SDK} ${to} does not pin ${name} to an exact version (got "${version}")`)
    pins[name] = version
  }

  Object.assign(manifest.dependencies, pins)
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n")
  run("npm", ["install"])
  run("npm", ["run", "build:browser"])

  for (const [name, version] of Object.entries(pins)) console.log(`${name} ${version}`)
  console.log(`${SDK} moved from ${from} to ${to} and the browser copy was rebuilt. Run the tests.`)
  report({ changed: true, from, to })
}

try {
  main()
} catch (error) {
  console.error(error.message)
  process.exit(1)
}
