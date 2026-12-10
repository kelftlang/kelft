import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {compilerEnvironment,hostTarget,readJSON,requireThat,root,safeFile,sha256} from './common.mjs';

// Release-only transport. The checkout supplies the policy inputs, independently of any proposed update.
let prepared;
const decisions=new Map();
export function createPolicyWorkDirectory(temporary=os.tmpdir()){
 return fs.mkdtempSync(path.join(fs.realpathSync.native(temporary),'kelft-seed-policy-'));
}

// Diagnose the retained broker's generic snapshot error without altering its decision.
export function hostInputDifferences(inputs){
 const differences=[];
 for(const input of inputs){
  try{
   const stat=fs.lstatSync(input.path);
   if(!stat.isFile()||stat.size>64*1024*1024){
    differences.push(input.path+' is not a bounded regular file');
    continue;
   }
   const actual=sha256(fs.readFileSync(input.path)),mode=stat.mode&0o7777;
   if(actual!==input.sha256||stat.size!==input.size||mode!==input.mode){
    differences.push(`${input.path}: expected ${input.sha256} ${input.size} bytes mode ${input.mode.toString(8)}, observed ${actual} ${stat.size} bytes mode ${mode.toString(8)}`);
   }
  }catch(error){differences.push(input.path+': '+error.code);}
 }
 return differences;
}
function run(file,args,cwd){
 const result=spawnSync(file,args,{cwd,env:compilerEnvironment(),encoding:'utf8',timeout:120000,maxBuffer:1<<20,windowsHide:true});
 requireThat(!result.error&&result.status===0,'Native seed policy failed: '+(result.error?.message??result.stderr).slice(0,400));
 return result.stdout.trim();
}
function prepare(){
 const receipt=readJSON(path.join(root,'maintenance/seed-policy.json')),target=hostTarget();
 const source=fs.existsSync(path.join(root,'.publication.json'))?path.join(root,receipt.entry):path.resolve(receipt.entry);
 const bytes=fs.readFileSync(source);
 requireThat(receipt.schema==='kelft.seed-policy-bootstrap/1'&&sha256(bytes)===receipt.sourceSHA256,'Reviewed seed policy source differs');
 const work=createPolicyWorkDirectory();
 process.once('exit',()=>fs.rmSync(work,{force:true,recursive:true}));
 const suffix=target.startsWith('windows')?'.exe':'',program=path.join(work,'policy'+suffix);
 if(target==='linux-x86_64'||target==='linux-arm64'){
  const expected=target==='linux-arm64'?receipt.arm64ExecutableSHA256:receipt.linuxExecutableSHA256;
  const image=fs.readFileSync(path.join(root,'maintenance/seed-policy-'+target));
  requireThat(sha256(image)===expected,'Reviewed seed policy executable differs');
  fs.writeFileSync(program,image,{flag:'wx',mode:0o500});
  return {program,work,identity:expected};
 }
 const seedRoot=path.join(root,'bootstrap',target),assets=readJSON(path.join(root,'bootstrap/assets.json'));
 const manifest=fs.readFileSync(safeFile(seedRoot,'seed.json'));
 requireThat(assets.files.find(r=>r.path===target+'/seed.json')?.sha256===sha256(manifest),'Seed policy producer manifest differs');
 const seed=JSON.parse(manifest),pin=seed.producer,compiler=seed.files.find(r=>r.path==='rootfs/compiler'+suffix);
 requireThat(compiler?.sha256===receipt.retainedCompilers[target]&&compiler.sha256===pin.compilerSHA256,'Seed policy compiler differs');
 const launch=path.join(work,'kelft'+suffix),launcher=fs.readFileSync(safeFile(seedRoot,'bin/kelft'+suffix));
 requireThat(sha256(launcher)===pin.coordinatorSHA256,'Seed policy launcher differs');
 fs.writeFileSync(launch,launcher,{mode:0o500,flag:'wx'});
 fs.writeFileSync(path.join(work,'policy.kelft'),bytes);
 const result=JSON.parse(run(launch,['bootstrap','--package',seedRoot,'--','native-build','policy.kelft','--project-root',work,'-o',program],work));
 const identity=sha256(fs.readFileSync(program));
 requireThat(result.executableHash===identity&&(target!=='windows-x86_64'||identity===receipt.windowsExecutableSHA256),'Seed policy build receipt differs');
 const doctor=JSON.parse(run(launch,['bootstrap','--package',seedRoot,'--','doctor','--json'],work));
 const boundary=doctor.boundary;
 requireThat(typeof boundary==='string'&&path.isAbsolute(boundary)&&sha256(fs.readFileSync(boundary))===pin.boundarySHA256,'Seed policy broker differs');
 return {work,program,identity,boundary,seedRoot:path.dirname(path.dirname(boundary)),target};
}
export const seedDecision=(...fields)=>runSeedRequest(['kelft.seed-policy/1',...fields]);
export function runSeedRequest(args){
 if(args.some(value=>typeof value!=='string'||value.includes('\0')||Buffer.byteLength(value)>512)||args.length>8)return 'reject';
 prepared??=prepare();
 const key=JSON.stringify(args);
 if(decisions.has(key))return decisions.get(key);
 const {program,work,identity,boundary,seedRoot,target}=prepared;
 let output;
 if(!boundary)output=run(program,args,work);
 else {
  const result=path.join(work,'result.json');
  fs.rmSync(result,{force:true});
  output=run(boundary,[...(target.startsWith('linux')?[]:['--installed-root',seedRoot]),'candidate-run',program,'--project-root',work,'--artifact-hash',identity,'--result',result,'--timeout-ms','10000','--memory-bytes','1073741824','--stdout-bytes','4096','--stderr-bytes','4096','--policy','{"execute":false,"read":[],"write":[]}','--',...args],work);
  const record=readJSON(result);requireThat(record.exit===0&&record.boundaryFailure===0,'Seed policy execution was incomplete');
 }
 requireThat(['allow','reuse','recheck','reject','deny-path','deny-transition','deny-evidence','deny-obligations'].includes(output),'Invalid native seed policy decision');
 if(decisions.size<8192)decisions.set(key,output);
 return output;
}
