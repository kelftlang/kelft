import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {json,readJSON,safeFile,sha256,requireThat} from './common.mjs';
import {seedDecision} from './seed-policy.mjs';

export const linuxTarget = target => ['linux-x86_64','linux-arm64'].includes(target);
export const proofPath = target => 'release-evidence/'+target+'-relink.json';
const procedure = 'scripts/test-refreshed-linux-relink.mjs';
const hashFile = file => sha256(fs.readFileSync(file));
const digest = value => typeof value === 'string' && /^sha256:[0-9a-f]{64}$/.test(value);

export function procedureIdentity(directory) {
  const files = [procedure,'scripts/build-ubuntu-boundary.py','scripts/seed.mjs','scripts/seed-payload.mjs',
    'scripts/release-generation.mjs','host/scripts/build-native-installed-host.mjs','host/scripts/direct-toolchain.mjs'];
  return sha256(json(files.map(name => [name,hashFile(safeFile(directory,name))])));
}

export function currentProof(directory,target,review,proof,{required=false}={}) {
  const stale = reason => {
    if (required) throw Error('Fresh modified-runtime relink proof required for '+target+': '+reason);
    return false;
  };
  requireThat(linuxTarget(target),'Expected Linux relink target');
  const prefix = 'bootstrap/'+target+'/';
  const source = 'release-evidence/'+target+'-strlen.c';
  requireThat(review?.evidence===proofPath(target) && review.modifiedSource===source &&
    review.modifiedSourceSHA256===hashFile(safeFile(directory,source)),'Unreviewed relink source or destination: '+target);
  if (!proof || !['modifiedObjectSHA256','modifiedLibcSHA256','modifiedHostSHA256','modifiedBoundarySHA256',
        'hostBuildScriptSHA256'].every(key=>digest(proof[key]))) return stale('incomplete execution or artifact evidence');
  const receipt = safeFile(directory,prefix+'provenance/refresh.json');
  if (!fs.existsSync(receipt)) return stale('missing component receipt');
  const inputs = readJSON(receipt).host.staticRuntimeInputs;
  const names = ['libc.a','libgcc.a','libgcc_eh.a'];
  requireThat(Array.isArray(inputs)&&inputs.length===names.length,'Unexpected static runtime inventory: '+target);
  if (!Array.isArray(proof.originalRuntimeInputs)) return stale('missing static runtime inventory');
  const archives = readJSON(safeFile(directory,'bootstrap/sources/dependencies/'+target+'/index.json')).packages
    .find(row=>row.source==='glibc').archives;
  const expected = [hashFile(safeFile(directory,prefix+'seed.json')),hashFile(receipt),review.modifiedSourceSHA256,
    archives.find(row=>row.path.endsWith('.orig.tar.xz')).sha256];
  const observed = [proof.seedManifestSHA256,proof.refreshSHA256,proof.modifiedSourceSHA256,proof.sourceArchiveSHA256];
  for (const name of names) {
    const linked = inputs.filter(row=>path.basename(row.path)===name);
    requireThat(linked.length===1 && digest(linked[0].sha256),'Missing reviewed runtime input: '+target+' '+name);
    expected.push(linked[0].sha256);
    const supplied = proof.originalRuntimeInputs?.filter(row=>row.name===name);
    if (supplied?.length!==1) return stale(name);
    observed.push(supplied[0].sha256);
  }
  const labels=['seed.json','provenance/refresh.json',source,'glibc source archive',...names];
  const contract={schema:'kelft.modified-runtime-relink/1',target,status:'passed',modifiedRuntimeSource:true,
    modifiedHostExecution:true,originalHostsUnchanged:true,emptyRuntimePATH:true,releaseEligible:false};
  for(const [key,value] of Object.entries(contract)){
    labels.push(key);expected.push(value);observed.push(proof[key]);
  }
  labels.push('review status','relink procedure');
  expected.push('passed',procedureIdentity(directory));
  observed.push(review.status,review.procedureSHA256);
  if (seedDecision('retain',sha256(json(expected)),sha256(json(observed)))==='allow') return true;
  return stale(labels[expected.findIndex((value,i)=>value!==observed[i])]??'relink procedure');
}

export function retainedProof(directory,target) {
  const review = readJSON(path.join(directory,'release-review.json')).relink.find(row=>row.target===target);
  const file = safeFile(directory,proofPath(target));
  if (!fs.existsSync(file)) return false;
  const bytes = fs.readFileSync(file);
  requireThat(sha256(bytes)===review?.evidenceSHA256,'Relink evidence changed: '+target);
  return currentProof(directory,target,review,JSON.parse(bytes));
}

// The synchronous consumer reads a disposable view. Changed files always receive new inodes.
export function withSeedOverlay(directory,updates,action) {
  const parent = safeFile(directory,'build');
  fs.mkdirSync(parent,{recursive:true});
  const view = fs.mkdtempSync(path.join(parent,'relink-view-'));
  try {
    const inventory = readJSON(path.join(directory,'.publication.json'));
    const rows = new Map(inventory.files.map(row=>[row.path,row]));
    for (const [name,item] of updates) {
      if (name==='.publication.json') continue;
      if (item) rows.set(name,{path:name,bytes:item.data.length,sha256:sha256(item.data)});
      else rows.delete(name);
    }
    for (const name of rows.keys()) {
      const dest = safeFile(view,name);
      fs.mkdirSync(path.dirname(dest),{recursive:true});
      const change = updates.get(name);
      if (change) fs.writeFileSync(dest,change.data,{mode:change.mode,flag:'wx'});
      else fs.linkSync(safeFile(directory,name),dest);
    }
    fs.writeFileSync(path.join(view,'.publication.json'),updates.get('.publication.json')?.data ??
      json({...inventory,files:[...rows.values()].sort((a,b)=>a.path<b.path?-1:1)}));
    return action(view);
  } finally { fs.rmSync(view,{recursive:true,force:true}); }
}

export function produceRelink(directory,target,updates,output) {
  if (!linuxTarget(target)) return null;
  const generate = view => {
    if (retainedProof(view,target)) return null;
    const review = readJSON(path.join(view,'release-review.json')).relink.find(row=>row.target===target);
    requireThat(review?.status==='passed','Relink procedure requires a reviewed source: '+target);
    const out = path.join(output,'modified-runtime');
    execFileSync(process.execPath,[safeFile(view,procedure),view,out],{stdio:'inherit'});
    const proof = readJSON(path.join(out,'relink.json'));
    const procedureSHA256 = procedureIdentity(view);
    currentProof(view,target,{...review,procedureSHA256},proof,{required:true});
    return {procedureSHA256,proof};
  };
  return updates.size ? withSeedOverlay(directory,updates,generate) : generate(directory);
}
