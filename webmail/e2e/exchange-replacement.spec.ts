import { expect, test, type Locator, type Page, type Route } from './fixtures/test';

const permissions = ['read','run','decide','attest','audit','publish','delete'].map((name) => `exchange.assessment.${name}`);
const registry = {
  schemaVersion:'setjoin.exchange.projection/v1',registryVersion:1,catalogVersion:1,sourceDigest:'c'.repeat(64),
  capabilities:Array.from({length:31},(_,index)=>({id:`EX-CAP-${String(index).padStart(2,'0')}`,category:'mailbox',outcome:{zh:`功能 ${index}`,en:`Outcome ${index}`},mappingMaximum:'native',claimMaximum:'experimental',phaseImpacts:[]})),
  supportCells:[{id:'EX2019-ONPREM-INITIAL',productFamily:'Exchange Server 2019',topology:'on_premises',admission:'unassessed',digest:'a'.repeat(64),collectorVersion:'1'}],
};
const project={id:9,domainId:1,name:'Exchange 华东',state:'active',retentionUntil:null,createdAt:'2026-08-23T00:00:00Z',updatedAt:'2026-08-23T00:00:00Z'};
const run={id:17,projectId:9,generation:2,state:'partial',supportCellId:'EX2019-ONPREM-INITIAL',supportCellDigest:'a'.repeat(64),registryVersion:1,registryDigest:'c'.repeat(64),catalogVersion:1,collectorVersion:'1',errorCode:null,createdAt:'2026-08-23T00:00:00Z',updatedAt:'2026-08-23T00:00:00Z',completedAt:null};

async function json(route:Route, body:unknown,status=200){await route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)});}
async function clickMutation(page:Page, button:Locator, path:string, message:string, ready:Locator = button){
  await expect(button).toBeEnabled();
  await Promise.all([
    page.waitForResponse((response)=>response.url().includes(path)&&response.request().method()!=='GET'),
    button.click(),
  ]);
  await expect(page.getByText(message, { exact: true })).toBeVisible();
  await expect(ready).toBeEnabled();
}
async function install(page:Page, granted=permissions, mutations:string[]=[]){
  await page.addInitScript(()=>{ localStorage.setItem('locale','zh'); localStorage.setItem('sj-welcome-tour:admin@test.local','1'); });
  await page.routeWebSocket(/\/jmap\/ws(?:\?|$)/, () => {});
  await page.route(/^https?:\/\/[^/]+\/(auth|jmap|api)\b/,(route)=>json(route,{}));
  await page.route(/\/auth\/me(?:\?|$)/,(route)=>json(route,{user_id:71,email:'admin@test.local',display_name:'Admin',is_admin:true,has_mailbox:true,totp_enabled:true,delegates:[],impersonating:false}));
  await page.route(/(?:\.well-known\/jmap|\/jmap\/session)(?:\?|$)/,(route)=>json(route,{apiUrl:'/jmap',downloadUrl:'/blobs/{blobId}',uploadUrl:'/upload',eventSourceUrl:'/events',state:'1',username:'admin@test.local',accounts:{admin:{name:'admin',isPersonal:true,accountCapabilities:{}}},primaryAccounts:{'urn:ietf:params:jmap:mail':'admin'},capabilities:{'urn:setjoin:params:jmap:mail':{admin:{consoles:['mail'],permissions:granted}}}}));
  await page.route(/\/api\/user\/offline\/caps(?:\?|$)/,(route)=>json(route,{allowed:false}));
  // Intercept all assessment requests. The synthetic projection
  // changes with server-style acknowledgements, including snake_case writes.
  let generation = run.generation;
  let state = run.state;
  await page.route(/\/api\/admin\/exchange-replacement\//, async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.split('/exchange-replacement/')[1];
    if (request.method() === 'GET') {
      if (path === 'registry') return json(route,registry);
      if (path === 'projects') return json(route,[project]);
      if (path === 'projects/9/runs') return json(route,[{ ...run, generation, state }]);
      if (path === 'runs/17/audit') return json(route,{
        claims:[{run_id:17,projection_digest:'d'.repeat(64)}],attestations:[],evidence:[],publications:[]
      });
      return json(route,{},404);
    }
    mutations.push(request.url());
    const body = request.postDataJSON();
    if (path === 'projects') return json(route, { id:10, domain_id:body.domainId }, 201);
    if (path === 'projects/9/runs') return json(route, { id:17, project_id:9, generation }, 201);
    if (path === 'runs/17/transition' && body.expectedGeneration === generation) {
      state = body.state;
      return json(route, { id:17, project_id:9, generation:++generation, state });
    }
    if (path === 'runs/17/attestations') return json(route,{ run_id:17, kind:body.kind, subject_digest:body.subjectDigest },201);
    if (path === 'runs/17/decisions' && body.expectedGeneration === generation) {
      generation++;
      return json(route, { run_id:17, capability_id:body.capabilityId, decision:body.decision, outcome_mapping:body.outcomeMapping });
    }
    if (path === 'runs/17/claims/resolve' && body.expectedGeneration === generation) {
      return json(route, { run_id:17, run_generation:generation, projection_digest:'d'.repeat(64) }, 201);
    }
    if (path === 'runs/17/publications') return json(route, { run_id:17, projection_digest:body.projectionDigest }, 201);
    if (path === 'projects/9/deletions') return json(route, { project_id:9, run_id:17, artifact_id:null, scope:'run' }, 202);
    return json(route,{},400);
  });
}

test.describe('Exchange replacement evidence-gated admin journey @admin',()=>{
  test.use({storageState:{cookies:[],origins:[]},serviceWorkers:'block',timezoneId:'UTC'});
  test('all six views, 31 outcomes, and every authorized mutation stay visible and bounded',async({page})=>{
    const mutations:string[]=[]; await install(page,permissions,mutations); await page.goto('/admin/exchange-replacement');
    await expect(page.getByText(/仅用于评估/)).toBeVisible();
    for(const name of ['概览','评估运行','功能结果','映射','文档','设置']) await expect(page.getByRole('navigation',{name:'评估视图'}).getByRole('button',{name,exact:true})).toBeVisible();
    await page.getByRole('button',{name:'功能结果'}).click(); await expect(page.locator('.outcomes article')).toHaveCount(31); await expect(page.getByText('EX-CAP-00')).toBeVisible();
    await page.getByRole('button',{name:'评估运行'}).click();
    await page.getByLabel('域 ID').fill('1'); await page.getByLabel('新项目名称').fill('迁移评估');
    const createProject = page.getByRole('button',{name:'创建项目'}); await clickMutation(page,createProject,'/projects','项目已创建',page.getByLabel('新项目名称'));
    await expect(createProject).toBeDisabled();
    await page.getByLabel('域 ID').fill('1'); await page.getByLabel('新项目名称').fill('迁移评估二');
    await expect(createProject).toBeEnabled();
    const createRun = page.getByRole('button',{name:'新建运行'}); await clickMutation(page,createRun,'/projects/9/runs','运行已创建');
    await page.getByLabel('下一状态').selectOption('ready');
    const transition = page.getByRole('button',{name:'更新运行状态'}); await clickMutation(page,transition,'/runs/17/transition','运行状态已更新',createRun);
    await expect(page.getByRole('combobox',{ name:'运行', exact:true })).toHaveValue('17');
    await page.getByLabel('SHA-256').fill('b'.repeat(64)); const attest = page.getByRole('button',{name:'记录证明'}); await clickMutation(page,attest,'/runs/17/attestations','证明已记录',page.getByLabel('SHA-256'));
    await expect(attest).toBeDisabled();
    await page.getByLabel('SHA-256').fill('c'.repeat(64)); await expect(attest).toBeEnabled();
    await page.getByRole('button',{name:'映射',exact:true}).click(); await page.getByLabel('功能').selectOption('EX-CAP-00'); await page.getByLabel('原因').fill('逐项验证');
    await page.getByRole('button',{name:'记录决定'}).click();
    await expect(page.getByRole('dialog')).toContainText('#17');
    const decide = page.getByRole('button',{name:'确认决定'}); await clickMutation(page,decide,'/runs/17/decisions','决定已记录',page.getByLabel('功能',{exact:true}));
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await page.getByLabel('功能',{exact:true}).selectOption('EX-CAP-01'); await page.getByLabel('原因').fill('再次验证');
    await expect(page.getByRole('button',{name:'记录决定'})).toBeEnabled();
    await page.getByRole('button',{name:'文档'}).click(); const resolve = page.getByRole('button',{name:'解析声明快照'}); await clickMutation(page,resolve,'/runs/17/claims/resolve','声明快照已解析');
    await page.getByLabel('投影摘要').fill('d'.repeat(64)); const publish = page.getByRole('button',{name:'发布',exact:true}); await clickMutation(page,publish,'/runs/17/publications','发布回执已记录',page.getByLabel('投影摘要'));
    await expect(publish).toBeDisabled();
    await page.getByLabel('投影摘要').fill('e'.repeat(64)); await expect(publish).toBeEnabled();
    await page.getByRole('navigation',{name:'评估视图'}).getByRole('button',{name:'设置',exact:true}).click(); await page.getByLabel('原因').fill('保留期结束'); await page.getByRole('button',{name:'提交删除请求'}).click();
    await expect(page.getByRole('dialog')).toContainText('Exchange 华东');
    const deletion = page.getByRole('button',{name:'确认删除请求'});
    await clickMutation(page,deletion,'/projects/9/deletions','删除请求已记录',page.getByRole('button',{name:'提交删除请求'}));
    await expect(page.getByRole('dialog')).toHaveCount(0);
    expect(mutations).toHaveLength(8);
    expect(mutations.some((url)=>url.includes('/projects/9/deletions'))).toBe(true);
    await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBe(true);
  });

  test('read-only administrator sees evidence but no mutating controls on Chinese mobile',async({page})=>{
    await page.setViewportSize({width:375,height:812}); await install(page,['exchange.assessment.read']); await page.goto('/admin/exchange-replacement');
    await expect(page.getByText('评估状态')).toBeVisible(); await page.getByRole('button',{name:'评估运行'}).click();
    for(const name of ['新建运行','创建项目','记录证明']) await expect(page.getByRole('button',{name})).toHaveCount(0);
    await page.getByRole('navigation',{name:'评估视图'}).getByRole('button',{name:'设置',exact:true}).click(); await expect(page.getByText('已授予')).toHaveCount(1); await expect(page.getByText('未授予')).toHaveCount(6);
  });
});
