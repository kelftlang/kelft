// Run on the native Linux architecture with the release's offline Rust SDK.
// Arguments: public checkout (or authenticated subset), new output directory.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {pathToFileURL} from 'node:url';

assert.equal(process.platform, 'linux');
assert.ok(['x64', 'arm64'].includes(process.arch));
assert.equal(process.argv.length, 4);
const root = fs.realpathSync(process.argv[2]);
const out = path.resolve(process.argv[3]);
fs.mkdirSync(out);
const target = process.arch === 'arm64' ? 'linux-arm64' : 'linux-x86_64';
const triple = (process.arch === 'arm64' ? 'aarch64' : 'x86_64') + '-unknown-linux-gnu';
const json = file => JSON.parse(fs.readFileSync(file));
const digest = bytes => 'sha256:' + createHash('sha256').update(bytes).digest('hex');
const fileHash = file => digest(fs.readFileSync(file));
const load = name => import(pathToFileURL(path.join(root, name)));
const run = (file, args, options = {}) => execFileSync(file, args, {cwd:out, encoding:'utf8', ...options});
const inventory = json(path.join(root, '.publication.json'));
function reviewed(name) {
  const file = path.join(root, name);
  assert.equal(fileHash(file), inventory.files.find(row => row.path === name)?.sha256, name);
  return file;
}

const prefix = 'bootstrap/' + target;
const seedDir = path.join(root, prefix);
const manifestFile = reviewed(prefix + '/seed.json');
const refreshFile = reviewed(prefix + '/provenance/refresh.json');
const {verifySeed} = await load('scripts/seed.mjs');
const seed = verifySeed(seedDir, manifestFile, fileHash(manifestFile), target);
const {seedPayloadReader} = await load('scripts/seed-payload.mjs');
const reader = seedPayloadReader(seedDir, seed);
const runtimeModes = new Map(JSON.parse(reader.read('runtime-modes.json')).files.map(r => [r.path, r.mode]));
const install = path.join(out, 'package');
for (const row of seed.files) {
  const file = path.join(install, row.path);
  fs.mkdirSync(path.dirname(file), {recursive:true});
  fs.writeFileSync(file, reader.read(row.path));
  fs.chmodSync(file, runtimeModes.get(row.path) ?? row.mode);
}

const sourceRoot = 'bootstrap/sources/dependencies/' + target;
const sourceIndex = json(reviewed(sourceRoot + '/index.json'));
const glibc = sourceIndex.packages.find(row => row.source === 'glibc');
const archive = glibc.archives.find(row => row.path.endsWith('.orig.tar.xz'));
const archiveFile = reviewed(sourceRoot + '/' + archive.path);
assert.equal(fileHash(archiveFile), archive.sha256);
const upstream = run('/usr/bin/tar', ['-xOf', archiveFile, 'glibc-2.39/string/strlen.c']);
const source = reviewed('release-evidence/' + target + '-strlen.c');
const sdk = path.join(out, 'modified-sdk');
fs.mkdirSync(sdk);
const inputs = [];
const archives = json(refreshFile).host.staticRuntimeInputs;
for (const name of ['crt1.o','crti.o','crtn.o','crtbeginT.o','crtend.o','libc.a','libgcc.a','libgcc_eh.a']) {
  const actual = fs.realpathSync(run('/usr/bin/cc', ['-print-file-name=' + name]).trim());
  const sha256 = fileHash(actual);
  inputs.push({name, sha256});
  fs.copyFileSync(actual, path.join(sdk, name));
}
assert.deepEqual(archives.map(row => path.basename(row.path)).sort(), ['libc.a','libgcc.a','libgcc_eh.a']);
for (const row of archives) assert.equal(fileHash(path.join(sdk,path.basename(row.path))), row.sha256, row.path);
const object = path.join(sdk,'strlen.o'), libc = path.join(sdk,'libc.a');
run('/usr/bin/cc', ['-O2','-fno-builtin','-fno-stack-protector','-c',source,'-o',object]);
run('/usr/bin/ar', ['rDs',libc,object]);
assert.equal(digest(execFileSync('/usr/bin/ar',['p',libc,'strlen.o'])), fileHash(object));
const linker = path.join(out, 'sdk-cc');
const quote = s => "'" + s.replaceAll("'", "'\\''") + "'";
fs.writeFileSync(linker, '#!/bin/sh\nfor arg do\n case "$arg" in\n' +
  ' -static|-static-pie|-print-file-name=*) exec /usr/bin/cc -B ' + quote(sdk + '/') + ' -L ' + quote(sdk) +
  ' -Wl,--undefined=__kelft_relink_marker "$@" ;;\n esac\ndone\nexec /usr/bin/cc "$@"\n', {mode:0o755});
assert.equal(run(linker,['-print-file-name=libc.a']).trim(),libc);

// Select the modified SDK for the supervisor's single static link in a scratch copy.
const builder = reviewed('scripts/build-ubuntu-boundary.py');
const text = fs.readFileSync(builder, 'utf8');
const selection = 'subprocess.run(["/usr/bin/cc",';
assert.equal(text.split(selection).length, 2);
const proofBuilder = path.join(out,'build-boundary.py');
fs.writeFileSync(proofBuilder,text.replace(selection,'subprocess.run([' + JSON.stringify(linker) + ','));
const boundaryOut = path.join(out,'boundary');
run('/usr/bin/python3',['-I',proofBuilder,install,path.join(root,'host/native/standalone'),boundaryOut]);
const boundary = path.join(install,'bin/kelft-boundary');
fs.copyFileSync(path.join(boundaryOut,'kelft-boundary'),boundary);
assert.equal(fileHash(path.join(boundaryOut,'supervisor.json')),fileHash(path.join(install,'supervisor.json')));
const {inventorySDK,nativeFileHash} = await load('host/scripts/direct-toolchain.mjs');
const rust = run('rustup',['run','1.99.0-' + triple,'rustc','--print','sysroot']).trim();
const configuration = path.join(out,'rust-sdk.json');
fs.writeFileSync(configuration,JSON.stringify({schema:'kelft-native-rust-sdk/1',root:rust,
  rustcSHA256:nativeFileHash(path.join(rust,'bin/rustc')),cargoSHA256:nativeFileHash(path.join(rust,'bin/cargo')),
  libraryIdentity:inventorySDK(path.join(rust,'lib')).sha256}));
process.env.KELFT_NATIVE_RUST_SDK = configuration;
process.env['CARGO_TARGET_' + triple.toUpperCase().replaceAll('-','_') + '_LINKER'] = linker;
const host = path.join(install,'bin/kelft'), directory = path.join(out,'coordinator');
fs.mkdirSync(directory);
const {buildNativeInstalledHost} = await load('host/scripts/build-native-installed-host.mjs');
const args = {directory,boundary,compiler:path.join(install,'rootfs/compiler'),output:host,
  testingPolicy:path.join(install,'rootfs/policies/testing'),rebuildPolicy:path.join(install,'rootfs/policies/rebuild')};
if (target === 'linux-x86_64') {
  const {compilerCopy} = await load('scripts/release-generation.mjs');
  const project = path.join(out,'authoring-project');
  compilerCopy(root,project);
  const maximum = path.join(project,'maximum.json');
  fs.writeFileSync(maximum,JSON.stringify({read:['/project'],write:[],execute:false}));
  // The retained coordinator still pins the original supervisor during compilation.
  fs.copyFileSync(boundary,path.join(out,'modified-boundary'));
  fs.writeFileSync(boundary,reader.read('bin/kelft-boundary'));
  args.authoringPolicy = path.join(out,'intent-authoring');
  run(host,['native-build','selfhost/toolchain/intent-authoring.kelft','--project-root',project,
    '--capabilities',maximum,'-o',args.authoringPolicy],{cwd:project});
  fs.copyFileSync(path.join(out,'modified-boundary'),boundary);
}
buildNativeInstalledHost(args);
for (const file of [host,boundary]) assert.ok(fs.readFileSync(file).includes(Buffer.from('kelft-controlled-glibc-strlen-source')),file);
const project = path.join(out,'project');
fs.mkdirSync(project);
fs.writeFileSync(path.join(project,'hello.kelft'),'fn main()->void {println("modified runtime works");}\n');
const isolated = {cwd:project,env:{PATH:'',LC_ALL:'C'}};
assert.equal(JSON.parse(run(host,['doctor','--json'],isolated)).status,'success');
assert.equal(run(host,['run','hello.kelft','--project-root',project],isolated),'modified runtime works\n');
for (const row of seed.files) assert.equal(digest(reader.read(row.path)), row.sha256, row.path);
const report = {schema:'kelft.modified-runtime-relink/1',target,status:'passed',modifiedRuntimeSource:true,
  modifiedHostExecution:true,originalHostsUnchanged:true,seedManifestSHA256:fileHash(manifestFile),
  refreshSHA256:fileHash(refreshFile),sourceArchiveSHA256:archive.sha256,sourcePath:'string/strlen.c',
  originalSourceSHA256:digest(Buffer.from(upstream)),modifiedSourceSHA256:fileHash(source),originalRuntimeInputs:inputs,
  modifiedLibcSHA256:fileHash(libc),modifiedObjectSHA256:fileHash(object),modifiedHostSHA256:fileHash(host),
  modifiedBoundarySHA256:fileHash(boundary),hostBuildScriptSHA256:fileHash(proofBuilder),
  method:'Replace the compiled strlen member in a copy of the refreshed host runtime archive, link both hosts through that SDK, and execute doctor and Hello World.',
  emptyRuntimePATH:true,releaseEligible:false};
fs.writeFileSync(path.join(out,'relink.json'),JSON.stringify(report,null,2)+'\n');
console.log(target, fileHash(path.join(out,'relink.json')));
