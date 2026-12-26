// Exercise the real settings-save functions with a minimal DOM and mocked API.
const {chromium}=require('playwright');
const fs=require('fs'),path=require('path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..');
function source(file,name){
 const text=fs.readFileSync(path.join(root,'templates/components',file),'utf8');
 const declarations=[...text.matchAll(/^    (?:async )?function (\w+)\(/gm)];
 const index=declarations.findIndex(m=>m[1]===name);assert.ok(index>=0,name);
 return text.slice(declarations[index].index,declarations[index+1]?.index ?? text.indexOf('</script>',declarations[index].index));
}
const code=[
 ['system_settings_modal.html','triggerSysAutoSave'],['system_settings_modal.html','confirmTokenSave'],['system_settings_modal.html','loadAllSystemSettings'],
 ['global_settings_modal.html','triggerGsAutoSave'],['sub_links_modal.html','saveCustomSubNameDebounced'],
 ['cf_modal.html','cftStreamTunnelCommandLog'],['cf_modal.html','cftBuildTunnelNodeItem'],
 ['cf_modal.html','triggerCftAutoSave'],['cf_modal.html','cftShowSaveIndicator'],['cf_modal.html','cftTunnelAutoUpdateToggle'],['cf_modal.html','cftIPOptAutoUpdateToggle']
].map(([file,name])=>source(file,name)).join('\n');
const ids=new Set([...code.matchAll(/getElementById\(\s*['"]([^'"]+)['"]/g)].map(m=>m[1]));
['sys_tg_bot_token','testTokenButton'].forEach(id=>ids.add(id));
const markup=[...ids].map(id=>/Modal$|Indicator$/.test(id)?`<div id="${id}" class="active"></div>`:id==='testTokenButton'?`<button id="${id}">确认</button>`:`<input id="${id}" value="100">`).join('');
const html=`<!doctype html><meta charset="utf-8">${markup}<script>
 let cftAutoSaveTimer=null,sysAutoSaveTimer=null,gsAutoSaveTimer=null,subNameSaveTimer=null,sysSettingsLoaded=true,gsSettingsLoaded=true,tgBotWhitelistItems=[],currentFormatKey=null;
 function collectSysDefaultInstallProtocols(){return 'reality'}
 function loadNodesList(){} function resetTokenConfirmBtn(){} function renderRightPanel(){} function resizeSubLinkTextarea(){}
 ${code}
</script>`;
(async()=>{
 const browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{channel:'chrome'});
 try{
  const page=await browser.newPage(),errors=[],requests=[];let status='error',httpStatus=200;
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',route=>{
   const url=new URL(route.request().url());
   if(url.pathname==='/')return route.fulfill({contentType:'text/html',body:html});
   if(url.pathname==='/api/get-settings')return route.fulfill({status:503,json:{status:'error',message:'设置读取失败'}});
   if(['/api/update-settings','/api/cf/tunnel/settings'].includes(url.pathname)){requests.push(route.request().postDataJSON());return route.fulfill({status:httpStatus,json:{status,message:'保存失败 <img src=x onerror=alert(1)>'}});}
   errors.push(url.pathname);return route.abort();
  });
  await page.goto('https://settings.test/');
  const tunnel=await page.evaluate(()=>{
   let refreshes=0;
   window.cftEscapeHtml=String;
   window.cftShowTunnelCmdLog=window.cftAppendTunnelCmdLog=()=>{};
   window.cftLoadTunnelNodeSettings=()=>refreshes++;
   window.EventSource=class {close(){}};
   window.cftTunnelCmdEventSource=null;
   const pending=cftBuildTunnelNodeItem({uuid:'test',tunnel_starting:true,tunnel_enabled:false});
   cftStreamTunnelCommandLog('old','start','test');
   const old=cftTunnelCmdEventSource;
   cftStreamTunnelCommandLog('new','stop','test');
   old.onerror();
   const current=cftTunnelCmdEventSource;
   current.onmessage({data:'{"type":"progress"}'});
   const before=refreshes;
   current.onmessage({data:'{"type":"result","status":"error"}'});
   current.onerror();
   return [pending.includes('启动中'),pending.includes('checked onchange'),before,refreshes];
  });
  assert.deepEqual(tunnel,[true,true,0,1]);
  const cases=[['triggerSysAutoSave','sysSaveIndicator'],['triggerGsAutoSave','gsSaveIndicator'],['saveCustomSubNameDebounced','subSaveIndicator'],['cftTunnelAutoUpdateToggle','cftSaveIndicator'],['cftIPOptAutoUpdateToggle','cftSaveIndicator']];
  for(const [fn,indicator] of cases){
   await page.goto('https://settings.test/');
   for(const http of [200,500]){
    status='error';httpStatus=http;const before=requests.length;
    await page.evaluate(fn=>window[fn](),fn);
    await page.waitForFunction(id=>document.getElementById(id).textContent.includes('保存失败'),indicator);
    assert.equal(requests.length,before+1);assert.equal(await page.locator('#'+indicator+' img').count(),0);
    assert.ok(!(await page.locator('#'+indicator).innerText()).includes('已保存'));
   }
   status='success';httpStatus=200;await page.evaluate(fn=>window[fn](),fn);
   await page.waitForFunction(id=>document.getElementById(id).textContent.includes('已保存'),indicator);
  }
  await page.goto('https://settings.test/');
  const toggle=page.locator('#cft-enabled');
  await toggle.evaluate(el=>{el.type='checkbox';el.onchange=triggerCftAutoSave});
  for(const [http,reply,expected] of [[200,'error',false],[200,'success',true],[500,'success',true],[200,'error',true]]){
   status=reply;httpStatus=http;
   const before=requests.length,requested=!(await toggle.isChecked());
   await toggle.click();
   const message=http===200 && reply==='success'?'已保存':'保存失败';
   await page.waitForFunction(msg=>document.getElementById('cftSaveIndicator').textContent.includes(msg),message);
   assert.equal(requests.length,before+1);
   assert.deepEqual(requests.at(-1),{cf_tunnel_enabled:String(requested)});
   assert.equal(await toggle.isChecked(),expected);
   assert.equal(await toggle.isEnabled(),true);
  }
  await page.goto('https://settings.test/');
  await page.locator('#sys_tg_bot_token').evaluate(e=>{e.value='new-token';e.dataset.original='old-token'});
  status='error';await page.evaluate(()=>confirmTokenSave('sys_tg_bot_token','testTokenButton'));
  assert.equal(await page.locator('#testTokenButton').innerText(),'失败');
  assert.equal(await page.locator('#sys_tg_bot_token').getAttribute('data-original'),'old-token');
  status='success';await page.evaluate(()=>confirmTokenSave('sys_tg_bot_token','testTokenButton'));
  assert.match(await page.locator('#testTokenButton').innerText(),/已保存/);
  assert.equal(await page.locator('#sys_tg_bot_token').getAttribute('data-original'),'new-token');
  // A failed initial load must prevent bulk saves of empty/default controls.
  const before=requests.length;await page.evaluate(()=>{triggerSysAutoSave();return loadAllSystemSettings()});
  assert.match(await page.locator('#sysSaveIndicator').innerText(),/设置读取失败/);
  await page.evaluate(()=>{triggerSysAutoSave();gsSettingsLoaded=false;triggerGsAutoSave()});
  await page.waitForTimeout(750);assert.equal(requests.length,before);
  assert.match(await page.locator('#gsSaveIndicator').innerText(),/尚未加载/);
  // Exercise the actual database form without touching a real database.
  const dbCode=['collectPgParams','resetDBTestBtn','testDBConnectionAction','waitForDBRestart','runDBSwitch','migrateAndSwitchAction','switchDatabaseAction','switchBackToSqlite'].map(name=>source('system_settings_modal.html',name)).join('\n');
  const dbIds=new Set([...dbCode.matchAll(/getElementById\("([^"]+)"\)/g)].map(m=>m[1]));
  const dbMarkup=[...dbIds].map(id=>id.startsWith('db_pg_')?`<input id="${id}">`:`<div id="${id}"></div>`).join('');
  await page.setContent(dbMarkup+'<div id="dbSwitchBackWrap"><button>切回</button></div>');
  await page.addScriptTag({content:'let dbCurrentType="sqlite",dbTestPassed=false,dbSwitchPending=false;\n'+dbCode});
  const db=await page.evaluate(async()=>{
   const field=id=>document.getElementById('db_pg_'+id);
   field('host').value='db';field('password').value=" a'b ";
   const notices=[],posts=[];
   window.alert=message=>notices.push(message);
   window.waConfirm=async()=>true;
   window.fetch=async(url,opts)=>{
    if(url==='/api/db/test-connection'){
     if(field('host').value==='db') field('host').value='changed';
     return Response.json({status:'success',version:'<b>pg</b>'});
    }
    posts.push([url,JSON.parse(opts.body)]);
    return Response.json({status:'error',message:'<b>未完成</b>'});
   };
   await testDBConnectionAction();
   await migrateAndSwitchAction(); // stale test must not authorize a new host
   const stalePosts=posts.length;
   await testDBConnectionAction();
   window.waConfirm=async()=>{field('host').value='other';return true};
   await migrateAndSwitchAction();
   const changedPosts=posts.length;
   window.waConfirm=async()=>true;
   await testDBConnectionAction();
   await Promise.all([migrateAndSwitchAction(),migrateAndSwitchAction()]);
   await switchDatabaseAction();
   await switchBackToSqlite();
   const reply={restarting:true,boot_id:'original'};
   let polls=0;
   window.fetch=async()=>Response.json({status:'success',boot_id:++polls===1?'original':'new',data:{type:'postgres',healthy:true}});
   await waitForDBRestart(reply,'postgres');
   let wrongEngine=false;
   try{await waitForDBRestart(reply,'sqlite')}catch{wrongEngine=true}
   return {stalePosts,changedPosts,posts,notices,polls,wrongEngine,unsafe:document.querySelectorAll('#dbMigrateResult b, #dbTestResult b').length,result:document.getElementById('dbMigrateResult').textContent};
  });
  assert.equal(db.stalePosts,0);assert.equal(db.changedPosts,0);
  assert.deepEqual(db.posts.map(([url])=>url),['/api/db/migrate','/api/db/switch','/api/db/switch']);
  assert.equal(db.posts[0][1].switch_after_migration,true);assert.equal(db.posts[0][1].password," a'b ");
  assert.equal(db.posts[1][1].restart_panel,true);assert.deepEqual(db.posts[2][1],{type:'sqlite',restart_panel:true});
  assert.equal(db.unsafe,0);assert.equal(db.result,'<b>未完成</b>');assert.equal(db.polls,3);assert.equal(db.wrongEngine,true);
  assert.deepEqual(errors,[]);console.log('PASS: all six settings-save paths reject HTTP/JSON errors, show plain-text failures, preserve unsaved tokens, and block bulk saves after failed loading.');
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exit(1)});
