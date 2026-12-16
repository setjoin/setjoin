#!/usr/bin/env node

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import vm from "node:vm";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const AUTHORITY = path.join(
  ROOT,
  "webmail/src/lib/native/types.ts",
);
const TSCONFIG = path.join(ROOT, "webmail/tsconfig.json");
const GENERATED = path.join(
  ROOT,
  "webmail/src/lib/native/testdata/contract-members.generated.json",
);
const ELECTRON_BRIDGE = path.join(
  ROOT,
  "clients/desktop/electron/src/bridge.ts",
);

const require = createRequire(import.meta.url);
const ts = require(
  path.join(ROOT, "webmail/node_modules/typescript/lib/typescript.js"),
);

const GROUP_PROPERTIES = new Map([
  ["secureStore", "SecureStore"],
  ["vault", "VaultBridge"],
  ["db", "OfflineDbBridge"],
  ["attachmentCache", "AttachmentCacheBridge"],
  ["attachmentTransfer", "AttachmentTransferBridge"],
  ["driveMirror", "DriveMirrorBridge"],
  ["drive", "DriveBridge"],
]);

const CAPABILITY_REQUIREMENTS = new Map([
  ["push", ["pushRegister", "pushDevicePublicKey"]],
  ["biometric", ["biometricUnlock", "vault.unlockBiometric", "vault.isEnrolled"]],
  ["secureStore", ["secureStore"]],
  ["vault", ["vault"]],
  ["share", ["share"]],
  ["pickFile", ["pickFile"]],
  ["notify", ["notify"]],
  ["openExternal", ["openExternal"]],
  ["mailDb", ["db"]],
  ["deviceProof", ["deviceProof"]],
  ["driveMirror", ["driveMirror"]],
  ["drive", ["drive"]],
  ["attachmentCache", ["attachmentCache"]],
]);

class ContractError extends Error {}

function fail(message) {
  throw new ContractError(`E_NATIVE_CONTRACT_STALE: ${message}`);
}

function relative(file) {
  return path.relative(ROOT, file).replace(/\\/g, "/");
}

function diagnosticText(diagnostic) {
  const message = ts.flattenDiagnosticMessageText(diagnostic.messageText, "\n");
  if (!diagnostic.file || diagnostic.start === undefined) return message;
  const pos = diagnostic.file.getLineAndCharacterOfPosition(diagnostic.start);
  return `${relative(diagnostic.file.fileName)}:${pos.line + 1}:${pos.character + 1}: ${message}`;
}

function propertyName(node) {
  if (!node) return null;
  if (ts.isIdentifier(node) || ts.isStringLiteral(node)) return node.text;
  fail(
    `unsupported computed member in ${relative(AUTHORITY)}; ` +
      "use an identifier or string literal so the projection fails closed",
  );
}

function readContract() {
  const configRead = ts.readConfigFile(TSCONFIG, ts.sys.readFile);
  if (configRead.error) fail(`TypeScript config diagnostic: ${diagnosticText(configRead.error)}`);
  const parsed = ts.parseJsonConfigFileContent(
    configRead.config,
    ts.sys,
    path.dirname(TSCONFIG),
    undefined,
    TSCONFIG,
  );
  if (parsed.errors.length > 0) {
    fail(`TypeScript config diagnostic: ${diagnosticText(parsed.errors[0])}`);
  }
  const program = ts.createProgram(parsed.fileNames, parsed.options);
  const source = program.getSourceFile(AUTHORITY);
  if (!source) fail(`authority was not loaded by ${relative(TSCONFIG)}: ${relative(AUTHORITY)}`);

  const relevantDiagnostics = [
    ...program.getSyntacticDiagnostics(source),
    ...program.getSemanticDiagnostics(source),
  ];
  if (relevantDiagnostics.length > 0) {
    fail(`compiler diagnostic in authority: ${diagnosticText(relevantDiagnostics[0])}`);
  }

  const checker = program.getTypeChecker();
  const moduleSymbol = checker.getSymbolAtLocation(source);
  if (!moduleSymbol) fail(`cannot resolve module symbol for ${relative(AUTHORITY)}`);
  const exports = new Map(
    checker.getExportsOfModule(moduleSymbol).map((symbol) => [symbol.name, symbol]),
  );

  const interfaceNodes = new Map();
  for (const statement of source.statements) {
    if (ts.isInterfaceDeclaration(statement)) {
      interfaceNodes.set(statement.name.text, statement);
      const seen = new Set();
      for (const member of statement.members) {
        const name = propertyName(member.name);
        if (seen.has(name)) fail(`duplicate method/member ${statement.name.text}.${name} in ${relative(AUTHORITY)}`);
        seen.add(name);
      }
    }
  }

  const wanted = ["SetjoinNativeBridge", ...new Set(GROUP_PROPERTIES.values())];
  const groups = {};
  for (const interfaceName of wanted) {
    const symbol = exports.get(interfaceName);
    const declaration = interfaceNodes.get(interfaceName);
    if (!symbol || !declaration) {
      fail(`unresolved reachable interface ${interfaceName} in ${relative(AUTHORITY)}`);
    }
    const type = checker.getDeclaredTypeOfSymbol(symbol);
    const required = [];
    const optional = [];
    for (const prop of checker.getPropertiesOfType(type)) {
      const target = (prop.flags & ts.SymbolFlags.Optional) !== 0 ? optional : required;
      target.push(prop.name);
    }
    required.sort();
    optional.sort();
    groups[interfaceName] = { required, optional };
  }

  const capabilitiesSymbol = exports.get("NATIVE_CAPABILITIES");
  const declaration = capabilitiesSymbol?.valueDeclaration;
  if (!declaration || !ts.isVariableDeclaration(declaration) || !declaration.initializer) {
    fail(`NATIVE_CAPABILITIES is not a resolvable const array in ${relative(AUTHORITY)}`);
  }
  let initializer = declaration.initializer;
  if (ts.isAsExpression(initializer)) initializer = initializer.expression;
  if (!ts.isArrayLiteralExpression(initializer)) {
    fail(`NATIVE_CAPABILITIES must remain an array literal with string elements in ${relative(AUTHORITY)}`);
  }
  const capabilities = initializer.elements.map((element) => {
    if (!ts.isStringLiteral(element)) {
      fail(`unsupported NATIVE_CAPABILITIES element in ${relative(AUTHORITY)}`);
    }
    return element.text;
  });
  if (new Set(capabilities).size !== capabilities.length) {
    fail(`duplicate NATIVE_CAPABILITIES entry in ${relative(AUTHORITY)}`);
  }
  for (const capability of capabilities) {
    if (!CAPABILITY_REQUIREMENTS.has(capability)) {
      fail(`capability ${capability} has no structural requirement mapping in ${relative(import.meta.url)}`);
    }
  }

  return {
    schemaVersion: 1,
    authority: relative(AUTHORITY),
    typescriptVersion: ts.version,
    capabilities,
    groups,
  };
}

function stableJSON(value) {
  return `${JSON.stringify(value, null, 2)}\n`;
}

function transpileElectron(sourceText) {
  const output = ts.transpileModule(sourceText, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
    },
    fileName: ELECTRON_BRIDGE,
    reportDiagnostics: true,
  });
  if (output.diagnostics?.length) {
    fail(`Electron bridge compiler diagnostic: ${diagnosticText(output.diagnostics[0])}`);
  }
  const module = { exports: {} };
  vm.runInNewContext(output.outputText, {
    module,
    exports: module.exports,
    Uint8Array,
    Promise,
    JSON,
    encodeURIComponent,
  });
  return module.exports;
}

function objectShape(value) {
  const result = new Map();
  result.set("SetjoinNativeBridge", new Set(Object.keys(value)));
  for (const [property, interfaceName] of GROUP_PROPERTIES) {
    if (value[property] !== undefined) {
      if (value[property] === null || typeof value[property] !== "object") {
        fail(`shell member ${property} must be an object implementing ${interfaceName}`);
      }
      result.set(interfaceName, new Set(Object.keys(value[property])));
    }
  }
  return result;
}

function assertShellShape(shell, contract, shape, capabilities) {
  const allowedCapabilities = new Set(contract.capabilities);
  for (const capability of capabilities) {
    if (!allowedCapabilities.has(capability)) {
      fail(`${shell} advertises unsupported capability ${capability}; authority is ${relative(AUTHORITY)}`);
    }
    for (const requiredPath of CAPABILITY_REQUIREMENTS.get(capability)) {
      const [group, member] = requiredPath.split(".");
      const root = shape.get("SetjoinNativeBridge");
      if (!root.has(group)) {
        fail(`${shell} advertises ${capability} but group/member ${requiredPath} is absent`);
      }
      if (member) {
        const interfaceName = GROUP_PROPERTIES.get(group);
        if (!shape.get(interfaceName)?.has(member)) {
          fail(`${shell} advertises ${capability} but ${requiredPath} is absent`);
        }
      }
    }
  }

  for (const [interfaceName, actual] of shape) {
    const expected = contract.groups[interfaceName];
    if (!expected) fail(`${shell} exposes unknown group ${interfaceName}`);
    for (const member of expected.required) {
      if (!actual.has(member)) {
        fail(`${shell} is missing required ${interfaceName}.${member} from ${relative(AUTHORITY)}`);
      }
    }
    const allowed = new Set([...expected.required, ...expected.optional]);
    for (const member of actual) {
      if (!allowed.has(member)) fail(`${shell} exposes unknown ${interfaceName}.${member}`);
    }
  }
}

function electronProjection(contract, sourceText = fs.readFileSync(ELECTRON_BRIDGE, "utf8")) {
  const exports = transpileElectron(sourceText);
  if (typeof exports.buildBridge !== "function") {
    fail(`Electron seam ${relative(ELECTRON_BRIDGE)} does not export buildBridge(recordingInvoke)`);
  }
  const calls = [];
  const recordingInvoke = async (channel, ...args) => {
    calls.push({ channel, args });
    if (channel === "db_query") return "[]";
    if (channel === "pick_file") return null;
    return undefined;
  };
  const bridge = exports.buildBridge(recordingInvoke);
  const shape = objectShape(bridge);
  assertShellShape("Electron buildBridge", contract, shape, bridge.capabilities);
  return { bridge, shape, calls };
}

function runChecks(contract) {
  electronProjection(contract);
}

function expectFailure(label, fn, includes) {
  try {
    fn();
  } catch (error) {
    if (error instanceof ContractError && error.message.includes(includes)) return error.message;
    throw new ContractError(`E_NATIVE_CONTRACT_STALE: self-test ${label} produced wrong diagnostic: ${error}`);
  }
  throw new ContractError(`E_NATIVE_CONTRACT_STALE: self-test ${label} did not fail`);
}

function selfTest(contract) {
  const electronSource = fs.readFileSync(ELECTRON_BRIDGE, "utf8");
  const diagnostics = [
    expectFailure(
      "Electron advertised absent group",
      () => electronProjection(contract, electronSource.replace(/"attachmentCache",(\r?\n)\] as const/, '"ghostCapability",$1  "attachmentCache",$1] as const')),
      "unsupported capability ghostCapability",
    ),
    expectFailure(
      "Electron missing shell method",
      () => electronProjection(contract, electronSource.replace('isUnlocked: () => invoke("vault_is_unlocked") as Promise<boolean>,', "")),
      "VaultBridge.isUnlocked",
    ),
  ];
  for (const diagnostic of diagnostics) console.error(`${diagnostic} self_test_caught=true rerun='bash scripts/guards/check-native-contract-conformance.sh'`);
}

function usage() {
  console.log(`usage: node scripts/guards/native-contract-conformance.mjs <--check|--write|--self-test|--help>

--check      verify the generated TypeScript projection and Electron shell seam
--write      atomically regenerate contract-members.generated.json, then verify
--self-test  plant missing-member and advertisement drift
--help       show this help`);
}

function atomicWrite(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temporary = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(temporary, content, { mode: 0o600 });
  fs.renameSync(temporary, file);
}

function main() {
  const args = process.argv.slice(2);
  if (args.length !== 1 || !["--check", "--write", "--self-test", "--help"].includes(args[0])) {
    usage();
    process.exitCode = 2;
    return;
  }
  if (args[0] === "--help") {
    usage();
    return;
  }
  const contract = readContract();
  const expected = stableJSON(contract);
  if (args[0] === "--write") atomicWrite(GENERATED, expected);
  if (!fs.existsSync(GENERATED)) {
    fail(
      `${relative(GENERATED)} is missing; authority ${relative(AUTHORITY)}. ` +
        "Run `node scripts/guards/native-contract-conformance.mjs --write` then `bash scripts/guards/check-native-contract-conformance.sh`.",
    );
  }
  const actual = fs.readFileSync(GENERATED, "utf8");
  if (actual !== expected) {
    fail(
      `${relative(GENERATED)} is stale for ${relative(AUTHORITY)} (TypeScript ${ts.version}). ` +
        "Run `node scripts/guards/native-contract-conformance.mjs --write` then `bash scripts/guards/check-native-contract-conformance.sh`.",
    );
  }
  runChecks(contract);
  if (args[0] === "--self-test") selfTest(contract);
  console.log(
    `native-contract-conformance: OK (${contract.capabilities.length} capabilities, ` +
      `${Object.keys(contract.groups).length} groups; Electron seam)`,
  );
}

try {
  main();
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  if (error instanceof ContractError) {
    console.error(`  authority: ${relative(AUTHORITY)}`);
    console.error(`  generated: ${relative(GENERATED)}`);
    console.error("  repair: node scripts/guards/native-contract-conformance.mjs --write");
    console.error("  verify: bash scripts/guards/check-native-contract-conformance.sh");
  }
  process.exitCode = error instanceof ContractError ? 1 : 2;
}
