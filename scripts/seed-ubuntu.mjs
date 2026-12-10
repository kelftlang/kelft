import {seedDecision} from './seed-policy.mjs';
import fs from 'node:fs';
import path from 'node:path';
import {requireThat,json} from './common.mjs';
import {fileIdentity} from './release-contracts.mjs';

// This transition was reproduced against the published alpha.2 seed on Ubuntu 24.04.
const transitions = new Map([['linux-x86_64', {
 target:'linux-x86_64',
 files:{
  'bin/kelft-boundary':{before:'sha256:557d046d5902b422362b96e408dd8fb089569bf7fabe89c7e8bc6de81907e2a5',after:'sha256:0f021a5a091a676d8f17a4e795ff08c60bbe2be99a9a530c7c4ea59e075cdb30'},
  'supervisor.json':{before:'sha256:49055869e90107c3e7a1b5b217cb034e6c5491ab9a72a8448f0c63f6c05ecbb8',after:'sha256:d3c0d122c2929776b1a57b6612c3427c5ef15988306a417047a2d7b9c5e8fc7d'}
 }
}], ['linux-arm64', {
 target:'linux-arm64',
 files:{
  'bin/kelft-boundary':{before:'sha256:95cb84c99d11a7822b7a6a3775ea7ef70062f295cca55d2531aafe56867f4051',after:'sha256:025438ae7c939705be8525918b3eccb7dd6a4e351da59662effdd58007262cf0'},
  'supervisor.json':{before:'sha256:5e3ce4efa20f9bf40276bf876f865d61eb90a521ceff7360e51a31624cc98842',after:'sha256:964dfc49c702d41578fa34845d2d57a2a0a9ec189e8bc7f476ad55ecc38f1440'}
 }
}]]);
export const boundaryFor = target => transitions.get(target);
export function reviewedBoundaryChange(target,oldBinary,newBinary,oldDescriptor,newDescriptor){
 return seedDecision('boundary',target,oldBinary,newBinary,oldDescriptor,newDescriptor)==='allow';
}
export function prepareBoundary(directory,installation,output,run,transition){
 const prepared=path.join(output,'receipt-boundary');
 run('/usr/bin/python3',['-I',path.join(directory,'scripts/build-ubuntu-boundary.py'),installation,path.join(directory,'host/native/standalone'),prepared],'build-receipt-boundary');
 const observed=name=>[fileIdentity(path.join(installation,name)).sha256,fileIdentity(path.join(prepared,path.basename(name))).sha256];
 requireThat(reviewedBoundaryChange(transition.target,...observed('bin/kelft-boundary'),...observed('supervisor.json')),'Unexpected Ubuntu boundary transition');
 for(const name of Object.keys(transition.files)){
  const destination=path.join(installation,name);
  fs.chmodSync(destination,0o600);fs.copyFileSync(path.join(prepared,path.basename(name)),destination);fs.chmodSync(destination,name.startsWith('bin/')?0o755:0o644);
 }
}
export function probeBoundary(installation,project,run){
 const file=path.join(project,'boundary-probe.kelft'),policy=path.join(project,'read-grants.json');
 fs.writeFileSync(file,'fn main()->void { let words:Array<string>=args(); match read_text(words[0]) {Result::Ok(value)=>{println(value);},Result::Error(message)=>{println("read failed");}} }\n');
 fs.mkdirSync(path.join(project,'granted'));fs.writeFileSync(path.join(project,'granted/value'),'granted-sentinel');
 fs.writeFileSync(path.join(project,'withheld'),'withheld-sentinel');fs.writeFileSync(policy,json({read:['granted'],write:[],execute:false}));
 const cli=path.join(installation,'bin/kelft'),args=['run',file,'--project-root',project,'--capabilities',policy,'--'];
 run(cli,['doctor','--json'],'doctor-ubuntu');
 const granted=run(cli,[...args,'/project/granted/value'],'granted-read');
 requireThat(granted.stdout.trim()==='granted-sentinel','Granted file read failed');
 const denied=run(cli,[...args,'/project/withheld'],'withheld-read',1);
 requireThat(denied.stdout===''&&denied.stderr.trim()==='error[KRT_CAPABILITY]','Withheld file denial failed');
 return {doctor:true,grantedRead:true,withheldRead:'KRT_CAPABILITY'};
}
