// Native Linux host build with reviewed static linker inputs.
import fs from 'node:fs';import path from 'node:path';import {spawnSync} from 'node:child_process';import {pathToFileURL} from 'node:url';
import {hostTarget,requireThat} from './common.mjs';import {fileIdentity,writeJSON} from './release-contracts.mjs';
import {compilerCopy} from './release-generation.mjs';
export function staticRuntimeInputs(directory,target,inspect=fileIdentity,resolve=file=>file){
 const review=JSON.parse(fs.readFileSync(path.join(directory,'bootstrap/sources/dependencies',target,'index.json')));
 const rows=review.files.filter(row=>row.role?.startsWith('static '));
 requireThat(rows.length>=3,'Reviewed static runtime inputs required');
 return rows.map(row=>{
  const selectedPath=resolve(row.path),actual=inspect(selectedPath);
  if(actual.sha256!==row.sha256){
   const packages=path.join(directory,'host/native/linux-static-glibc/packages.json');
   const arch={'linux-x86_64':'amd64','linux-arm64':'arm64'}[target];
   const reviewed=arch && fs.existsSync(packages) && JSON.parse(fs.readFileSync(packages))[arch];
   requireThat(path.basename(row.path)==='libc.a' && reviewed && actual.sha256===reviewed.archiveSHA256,
    'Static host dependency bytes changed; explicit dependency/source review required: '+selectedPath+' ('+actual.sha256+')');
   return {path:row.path,selectedPath,role:row.role,...actual,package:reviewed.deb,packageSHA256:reviewed.debSHA256};
  }
  return {path:row.path,selectedPath,role:row.role,...actual};
 });
}
export async function coordinator(directory,installation,output,logs,{bootstrap=false}={}){
 const target=hostTarget(),suffix='',compiler=path.join(installation,'rootfs/compiler'+suffix),boundary=path.join(installation,'bin/kelft-boundary'+suffix),boundarySHA256=fileIdentity(boundary).sha256,policy=path.join(installation,'rootfs/policies/rebuild'+suffix),testingPolicy=path.join(installation,'rootfs/policies/testing'+suffix);
 const run=(file,args,name,settings={})=>{const result=spawnSync(file,args,{cwd:path.join(directory,'host'),encoding:'utf8',timeout:600000,maxBuffer:32<<20,windowsHide:true,...settings});fs.mkdirSync(logs,{recursive:true});fs.writeFileSync(path.join(logs,name+'.stdout'),result.stdout??'');fs.writeFileSync(path.join(logs,name+'.stderr'),result.stderr??'');requireThat(result.status===0,name+' failed: '+(result.error?.message||result.stderr||result.stdout).slice(0,2000));return result;};
 fs.chmodSync(path.join(installation,'bin/kelft'+suffix),0o700);
 let authoringPolicy=null;
 if(!bootstrap&&target==='linux-x86_64'){
   const project=path.join(output,'authoring-project');
   compilerCopy(directory,project);
   authoringPolicy=path.join(output,'intent-authoring'+suffix);const maximum=path.join(project,'intent-authoring-maximum.json');
   writeJSON(maximum,{read:['/project'],write:[],execute:false});
   run(path.join(installation,'bin/kelft'+suffix),['native-build','selfhost/toolchain/intent-authoring.kelft','--project-root',project,'--capabilities',maximum,'-o',authoringPolicy],'build-authoring-policy',{cwd:project});
 }
 let report;
 const triple=(process.arch==='arm64'?'aarch64':'x86_64')+'-unknown-linux-gnu',linker='/usr/bin/cc',staticInputs=staticRuntimeInputs(directory,target,fileIdentity,file=>run(linker,['-print-file-name='+path.basename(file)],'static-input-'+path.basename(file)).stdout.trim()),toolchain=process.env.KELFT_NATIVE_RUST_TOOLCHAIN??'1.99.0-'+triple,{inventorySDK,nativeFileHash}=await import(pathToFileURL(path.join(directory,'host/scripts/direct-toolchain.mjs'))),sdk=run('rustup',['run',toolchain,'rustc','--print','sysroot'],'rust-sdk').stdout.trim(),configuration=path.join(output,'rust-sdk.json');writeJSON(configuration,{schema:'kelft-native-rust-sdk/1',root:sdk,rustcSHA256:nativeFileHash(path.join(sdk,'bin/rustc')),cargoSHA256:nativeFileHash(path.join(sdk,'bin/cargo')),libraryIdentity:inventorySDK(path.join(sdk,'lib')).sha256});process.env.KELFT_NATIVE_RUST_SDK=configuration;process.env['CARGO_TARGET_'+triple.toUpperCase().replaceAll('-','_')+'_LINKER']=linker;const {buildNativeInstalledHost}=await import(pathToFileURL(path.join(directory,'host/scripts/build-native-installed-host.mjs')));fs.mkdirSync(path.join(output,'host'));report=buildNativeInstalledHost({directory:path.join(output,'host'),boundary,compiler,output:path.join(installation,'bin/kelft'),testingPolicy,authoringPolicy,rebuildPolicy:policy});report.staticRuntimeInputs=staticInputs;
 requireThat(fileIdentity(boundary).sha256===boundarySHA256,'Retained boundary changed');return report;
}
