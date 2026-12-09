package api

import (
	"os/exec"
	"strings"
	"testing"
)

func TestBalancersUIRouteTargetUsesPoolEntryAndOrdinarySave(t *testing.T) {
	runBalancersUIJS(t, `
const pool = {id:'pool/<id>',name:'Friendly <pool>',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'},{id:'other'}],tunnels:[{id:'p',name:'P',enabled:true,from_node_id:'hub'}],
  balancers:[pool,{...pool,id:'remote',node_id:'other'}],
  inbounds:[{id:'wg',tag:'wg-hub',node_id:'hub'},{id:'remote-in',tag:'remote-in',node_id:'other'}],
  clients:[{id:'client',uuid:'keep-uuid',wireguard:{wg:{private_key:'keep-key'}}}],
  routes:[{id:'first',enabled:true,node_id:'',outbound:'direct',domain:['domain:example.test'],ip:['192.0.2.0/24']},
    {id:'last',enabled:true,outbound:'block'}]};
TAB='routes'; routeCategories={domain:[],ip:[]};
assert.ok(outboundOptions('hub').includes('bal:'+pool.id));
assert.ok(!outboundOptions('hub').includes('bal:remote'));
assert.ok(outboundOptions('').includes('bal:remote'));
const html=cell('routes',0,ST.routes[0],{k:'outbound',outbound:true});
assert.ok(html.includes('value="bal:pool/&lt;id&gt;"'));
assert.ok(html.includes(esc(pool.name)) && html.includes(esc(pool.id)), 'friendly label includes stable ID');
edit('routes',0,'outbound',{value:'bal:'+pool.id});
assert.deepEqual(memberOptions(ST.routes[0],'route-inbounds').map(x=>x[0]),['wg-hub']);
assert.equal(element('global-save').disabled,false);
const before=JSON.parse(JSON.stringify(ST));
responses.push(before);
let applyWaits=0; waitApply=()=>{applyWaits++;};
await save();
assert.equal(calls.length,1);
assert.equal(calls[0].path,'/api/state');
assert.equal(calls[0].method,'PUT');
assert.deepEqual(JSON.parse(calls[0].body),before,'ordinary save preserves route order, conditions and keys');
assert.equal(applyWaits,1);
TAB='balancers'; BAL.loaded=true; render();
assert.equal(element('global-save').disabled,true);
await save();
assert.equal(calls.length,1,'only balancer tab blocks general Save');
`)
}

func TestBalancersUIPrimaryOrderIsPartOfSavedConfiguration(t *testing.T) {
	runBalancersUIJS(t, `
const saved = {id:'bal-1',name:'Order matters',node_id:'hub',primary_tunnel_ids:['a','b'],fallback_tunnel_id:'r'};
ST={nodes:[{id:'hub'}],tunnels:['a','b','r'].map(id=>({id,name:id,enabled:true,from_node_id:'hub'})),balancers:[saved]};
TAB='balancers'; BAL.loaded=true;
editBalancer(0);
assert.equal(balancerDirty(),false);
balancerPrimary({value:'a',checked:false});
balancerPrimary({value:'a',checked:true});
assert.deepEqual(BAL.draft.primary_tunnel_ids,['b','a']);
assert.equal(balancerDirty(),true,'primary order affects initial tie-break and must remain an unsaved change');
assert.equal(element('balancer-preview-button').disabled,true);
await previewBalancer();
assert.equal(calls.length,0,'must not display old saved ordering as the current draft');
`)
}

func TestBalancersUIHasIsolatedTab(t *testing.T) {
	b, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(b)
	for _, want := range []string{
		"['balancers','Балансировщики']",
		`id="global-save"`,
		"if(TAB==='balancers')",

		"Используйте кнопку сохранения в форме балансировщика",
		`id="balancer-editor"`,
		`id="balancer-list"`,
		".balancer-preview .tbl td",
		".balancer-preview .pill{white-space:normal}",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("isolated UI is missing %q", want)
		}
	}
}

func TestBalancersUICapabilityAndActivationComeFromServerNotRouteDraft(t *testing.T) {
	runBalancersUIJS(t, `
const pool={id:'pool',name:'Pool',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'}],tunnels:[],balancers:[pool],routes:[{enabled:true,outbound:'bal:pool'}],dns:{root:'draft.zone'}};
TAB='balancers'; BAL.loaded=true;
const routes=ST.routes, dns=ST.dns;
acceptBalancers({balancers:[pool],routing_available:true,automatic_failover_available:true,routing_enabled:false,active_balancer_ids:[]});
editBalancer(0);
assert.equal(balancerActive(pool.id),false,'unsaved route must never activate a pool');
assert.match(element('view').innerHTML,/Этап 2/);
assert.match(element('view').innerHTML,/Создайте.*Маршруты.*Сохранить.*применения/s);
assert.match(element('view').innerHTML,/создание.*не подключает/i);
assert.match(element('view').innerHTML,/Не подключён к маршрутам/);
acceptBalancers({balancers:[pool],routing_available:true,automatic_failover_available:true,routing_enabled:true,active_balancer_ids:['pool'],apply:{running:false,nodes:[{node_id:'hub',ok:false,err:'apply rejected'}]}});
render();
assert.equal(balancerActive(pool.id),true);
assert.match(element('view').innerHTML,/Подключён к сохранённым маршрутам/);
assert.match(element('apply').textContent,/не применилось/);
assert.equal(ST.routes,routes);
assert.equal(ST.dns,dns);
assert.equal(BAL.draft.id,'pool');
acceptBalancers({balancers:[pool],routing_available:false,routing_enabled:false,active_balancer_ids:[],automatic_failover_available:false});
render();
assert.match(element('view').innerHTML,/Маршрутизация балансировщиков недоступна/);
assert.ok(!calls.some(c=>c.path==='/api/state' || c.path==='/api/apply'));
`)
}

func TestBalancersUIProbeURLsAreOptionalValidatedAndDraftIsolated(t *testing.T) {
	runBalancersUIJS(t, `
const pool={id:'pool',name:'Pool',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f',probe_urls:['https://example.test/health?one=1&two=2']};
ST={nodes:[{id:'hub'}],tunnels:['p','f'].map(id=>({id,enabled:true,from_node_id:'hub'})),balancers:[pool],routes:[{name:'draft'}]};
TAB='balancers'; BAL.loaded=true; editBalancer(0);
assert.ok(element('view').innerHTML.includes('id="balancer-probe-urls"'));
assert.ok(element('view').innerHTML.includes('https://example.test/health?one=1&amp;two=2'));
assert.equal(balancerDirty(),false);
balancerProbeURLs('https://one.test/check\nhttp://two.test/alive\n');
assert.equal(balancerDirty(),true);
assert.deepEqual(pool.probe_urls,['https://example.test/health?one=1&two=2']);
assert.equal(element('balancer-preview-button').disabled,true);
for(const url of ['ftp://example.test','https://user:password@example.test','not a URL']){
  balancerProbeURLs(url);
  await saveBalancer();
  assert.match(BAL.error,/HTTP.*HTTPS|парол|URL/i);
  assert.equal(calls.length,0);
}
balancerProbeURLs('https://one.test/check\nhttp://two.test/alive');
responses.push({balancers:[{...pool,probe_urls:['https://one.test/check','http://two.test/alive']}],routing_available:true,active_balancer_ids:[]});
await saveBalancer();
assert.deepEqual(JSON.parse(calls[0].body).probe_urls,['https://one.test/check','http://two.test/alive']);
assert.equal(balancerDirty(),false);
balancerProbeURLs('');
responses.push({balancers:[{...pool,probe_urls:[]}],routing_available:true,active_balancer_ids:[]});
await saveBalancer();
assert.deepEqual(JSON.parse(calls[1].body).probe_urls||[],[],'empty means server defaults');
assert.deepEqual(BAL.draft.probe_urls||[],[]);
assert.equal(ST.routes[0].name,'draft');
assert.ok(!calls.some(c=>c.path==='/api/state' || c.path==='/api/apply'));
`)
}

func TestBalancersUIStickyShowsEffectiveHomeFallbackAndBlocked(t *testing.T) {
	runBalancersUIJS(t, `
const pool={id:'pool/<id>',name:'Pool',node_id:'hub',primary_tunnel_ids:['p','q'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'}],tunnels:['p','q','f'].map(id=>({id,name:'Name '+id,enabled:true,from_node_id:'hub'})),balancers:[pool],routes:[]};
TAB='balancers'; BAL.loaded=true;
acceptBalancers({balancers:[pool],routing_available:true,automatic_failover_available:true,active_balancer_ids:[pool.id]});
editBalancer(0);
const client=(id,home,effective)=>({id,email:'<'+id+'>',enabled:true,expired:false,primary_tunnel_id:home,effective_tunnel_id:effective});
const sticky={balancer_id:pool.id,node_id:'hub',mode:'sticky',active:true,routing_enabled:true,total_clients:4,
  groups:[{tunnel_id:'p',tunnel_name:'Name p',count:1,assigned_count:3,clients:[client('on-p','p','p')]},
    {tunnel_id:'q',tunnel_name:'Name q',count:0,assigned_count:1,clients:[]}],
  fallback:{tunnel_id:'f',tunnel_name:'Name f',count:2,clients:[client('on-f-one','p','f'),client('on-f-two','q','f')]},
  blocked_clients:[client('blocked','p','block')]};
responses.push(sticky);
await previewBalancer();
assert.equal(BAL.error,'');
assert.equal(BAL.preview.mode,'sticky');
const html=element('balancer-preview').innerHTML;
assert.match(html,/Постоянные назначения.*sticky/);
assert.ok(!html.includes('Предпросмотр первоначального распределения'));
assert.match(html,/сохранённые желаемые назначения/i);
assert.match(html,/статус применения.*шапке/i);
assert.match(html,/не доказывает.*трафик/i);
assert.match(html,/Назначено домой: 3/);
assert.match(html,/Сейчас: 1 клиент/);
assert.match(html,/Резерв: Name f.*2 клиента/s);
assert.match(html,/Заблокированы.*1 клиент/s);
assert.match(html,/Домашний туннель/);
assert.match(html,/Эффективный туннель/);
assert.ok(html.includes('Name p · p') && html.includes('Name f · f'));
assert.ok(html.includes('&lt;on-f-one&gt;') && html.includes('&lt;blocked&gt;'));
assert.ok(!html.includes('<on-f-one>'));
assert.match(html,/Всего клиентов: 4/);
assert.ok(!calls.some(c=>c.method==='POST' || c.path==='/api/state'));
const originalFetch=fetch; let resolve;
globalThis.fetch=(path,opt={})=>{calls.push({path,...opt});return new Promise(r=>resolve=r);};
const pending=previewBalancer();
balancerProbeURLs('https://changed.test');
resolve({status:200,ok:true,text:async()=>JSON.stringify(sticky)});
await pending;
assert.equal(BAL.preview,null,'probe URL edits invalidate an in-flight sticky response');
assert.match(element('balancer-preview').innerHTML,/Сначала сохраните/);
globalThis.fetch=originalFetch;
`)
}

func TestBalancersUIHealthUsesCachedStatusAndExplicitBusyProbe(t *testing.T) {
	runBalancersUIJS(t, `
const pool={id:'pool/<id>',name:'Pool',node_id:'hub',primary_tunnel_ids:['p','q'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'}],tunnels:['p','q','f'].map(id=>({id,name:'Name '+id,enabled:true,from_node_id:'hub'})),balancers:[pool],routes:[{name:'unsaved'}],dns:{root:'draft.zone'}};
TAB='balancers'; BAL.loaded=true;
acceptBalancers({balancers:[pool],routing_available:true,automatic_failover_available:true,active_balancer_ids:[pool.id]});
editBalancer(0);
const health={balancer_id:pool.id,enabled:true,automatic_failover:true,interval_seconds:10,failure_threshold:3,
  checks:[{tunnel_id:'p',state:'healthy',alive:true,failures:0,last_check:'2026-12-09T10:00:00Z',error:''},
    {tunnel_id:'q',state:'unknown',alive:false,failures:1,last_check:'',error:'<unknown>'},
    {tunnel_id:'f',state:'failed',alive:false,failures:3,last_check:'2026-12-09T10:00:00Z',error:'<timeout>'}]};
responses.push(health);
await loadBalancerHealth();
assert.equal(calls.length,1);
assert.equal(calls[0].path,'/api/balancers/'+encodeURIComponent(pool.id)+'/health');
assert.ok(!calls[0].method || calls[0].method==='GET');
assert.equal(calls[0].body,undefined);
let html=element('balancer-health').innerHTML;
assert.match(html,/Здоровье туннелей/);
assert.match(html,/Последний.*кэш/s);
assert.match(html,/не запускает.*провер/s);
assert.match(html,/не SSH/);
assert.match(html,/10.*3/s);
assert.match(html,/Работает/);
assert.match(html,/Неизвестно/);
assert.match(html,/Отказ/);
assert.match(html,/Резерв не готов/);
assert.ok(html.includes('2026-12-09T10:00:00Z') && html.includes('&lt;timeout&gt;'));
assert.ok(!html.includes('<timeout>'));
const originalFetch=fetch; let resolve;
globalThis.fetch=(path,opt={})=>{
  if(path.endsWith('/check')){calls.push({path,...opt});return new Promise(r=>resolve=r);}
  return originalFetch(path,opt);
};
const pending=loadBalancerHealth(true);
assert.equal(calls[1].path,'/api/balancers/'+encodeURIComponent(pool.id)+'/check');
assert.equal(calls[1].method,'POST');
assert.equal(BAL.busy,true);
assert.equal(element('balancer-health-refresh').disabled,true);
assert.equal(element('balancer-health-check').disabled,true);
await loadBalancerHealth(true);
assert.equal(calls.length,2,'double click must not start another health round');
responses.push({running:false,nodes:[{node_id:'hub',ok:true}]},
  {balancer_id:pool.id,node_id:'hub',mode:'sticky',active:true,routing_enabled:true,total_clients:0,groups:[],fallback:{tunnel_id:'f',count:0,clients:[]},blocked_clients:[]});
resolve({status:200,ok:true,text:async()=>JSON.stringify({...health,checks:health.checks.map(c=>({...c,state:'healthy',alive:true,failures:0,error:''}))})});
await pending;
assert.equal(BAL.busy,false);
assert.equal(element('balancer-health-refresh').disabled,false);
assert.match(element('balancer-health').innerHTML,/Резерв готов/);
assert.equal(ST.routes[0].name,'unsaved');
assert.equal(ST.dns.root,'draft.zone');
globalThis.fetch=originalFetch;
responses.push({...health,enabled:false,automatic_failover:false,reason:'Apply выключен <demo>',checks:[]});
await loadBalancerHealth();
html=element('balancer-health').innerHTML;
assert.match(html,/Автопереключение выключено/);
assert.ok(html.includes('Apply выключен &lt;demo&gt;'));
assert.ok(!html.includes('Резерв готов'));
assert.equal(element('balancer-health-check').disabled,true);
assert.ok(!calls.some(c=>c.path==='/api/state' || c.path==='/api/apply' && c.method==='POST'));
`)
}

func TestBalancersUIManualReturnIsConfirmedHealthyScopedAndDraftSafe(t *testing.T) {
	runBalancersUIJS(t, `
const pool={id:'pool/<id>',name:'Pool',node_id:'hub',primary_tunnel_ids:['p','q'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'}],tunnels:['p','q','f'].map(id=>({id,enabled:true,from_node_id:'hub'})),balancers:[pool],routes:[{name:'keep route draft'}],dns:{root:'keep.zone'}};
TAB='balancers'; BAL.loaded=true;
acceptBalancers({balancers:[pool],routing_available:true,automatic_failover_available:true,active_balancer_ids:[pool.id]});
editBalancer(0);
responses.push({balancer_id:pool.id,enabled:true,automatic_failover:true,interval_seconds:10,failure_threshold:3,
  checks:[{tunnel_id:'p',state:'healthy',alive:true,failures:0},{tunnel_id:'q',state:'failed',alive:false,failures:3},{tunnel_id:'f',state:'healthy',alive:true,failures:0}]});
await loadBalancerHealth();
const draft=BAL.draft, base=BAL.base, routes=ST.routes, dns=ST.dns;
assert.equal(element('balancer-return-all').disabled,true,'all homes must be healthy for return-all');
assert.match(element('balancer-health').innerHTML,/Вернуть группу/);
await returnBalancer(['q']);
await returnBalancer();
assert.equal(calls.length,1,'failed home and an unsafe return-all cannot be requested');
allowConfirm=false;
await returnBalancer(['p']);
assert.equal(calls.length,1);
assert.match(confirmations.at(-1),/IP/);
assert.match(confirmations.at(-1),/новые соединения/i);
allowConfirm=true;
const originalFetch=fetch;
globalThis.fetch=async(path,opt={})=>{calls.push({path,...opt});return {status:409,ok:false,text:async()=>JSON.stringify({error:'Home no longer healthy <error>'})};};
await returnBalancer(['p']);
assert.equal(calls[1].path,'/api/balancers/'+encodeURIComponent(pool.id)+'/return');
assert.equal(calls[1].method,'POST');
assert.deepEqual(JSON.parse(calls[1].body),{primary_tunnel_ids:['p']});
assert.match(BAL.error,/Home no longer healthy/);
assert.equal(BAL.draft,draft);
assert.equal(BAL.base,base);
assert.equal(ST.routes,routes);
assert.equal(ST.dns,dns);
assert.equal(BAL.busy,false);
globalThis.fetch=originalFetch;
responses.push({balancers:[pool],routing_available:true,automatic_failover_available:true,active_balancer_ids:[pool.id],apply:{running:false,nodes:[{node_id:'hub',ok:false,err:'apply rejected'}]}},
  {balancer_id:pool.id,node_id:'hub',mode:'sticky',active:true,routing_enabled:true,total_clients:1,
    groups:[{tunnel_id:'p',count:1,assigned_count:1,clients:[{id:'client',email:'client@test',enabled:true,primary_tunnel_id:'p',effective_tunnel_id:'p'}]}],fallback:{tunnel_id:'f',count:0,clients:[]},blocked_clients:[]});
await returnBalancer(['p']);
assert.equal(calls[2].method,'POST');
assert.equal(calls[3].path,'/api/balancers/'+encodeURIComponent(pool.id)+'/preview','return reads back persisted desired assignments');
assert.equal(BAL.error,'');
assert.equal(BAL.preview.groups[0].clients[0].effective_tunnel_id,'p');
assert.match(element('apply').textContent,/не применилось/);
assert.equal(BAL.draft,draft);
assert.equal(ST.routes,routes);
assert.equal(ST.dns,dns);
assert.ok(!calls.some(c=>c.path==='/api/state' || c.path==='/api/apply'));
`)
}

func TestBalancersUIManualReturnRequiresLatestSuccessfulSample(t *testing.T) {
	for _, tc := range []struct {
		name     string
		sample   string
		disabled string
	}{
		{"first_failure_debounced_healthy", `{state:'healthy',alive:true,failures:1,error:'probe failed'}`, "true"},
		{"failures_without_error", `{state:'healthy',alive:true,failures:1,error:''}`, "true"},
		{"error_without_failures", `{state:'healthy',alive:true,failures:0,error:'probe failed'}`, "true"},
		{"unknown_state_error", `{state:'unknown',alive:false,failures:0,error:'StateError'}`, "true"},
		{"unknown_with_successful_sample", `{state:'unknown',alive:true,failures:0,error:''}`, "true"},
		{"latest_success", `{state:'healthy',alive:true,failures:0,error:''}`, "false"},
		{"legacy_missing_failures_and_error", `{state:'healthy',alive:true}`, "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runBalancersUIJS(t, "const latest="+tc.sample+"; const disabled="+tc.disabled+";\n"+`
const pool={id:'pool',name:'Pool',node_id:'hub',primary_tunnel_ids:['p','q'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'}],tunnels:['p','q','f'].map(id=>({id,name:'Name '+id,enabled:true,from_node_id:'hub'})),balancers:[pool]};
TAB='balancers'; BAL.loaded=true;
acceptBalancers({balancers:[pool],routing_available:true,automatic_failover_available:true,active_balancer_ids:[pool.id]});
editBalancer(0);
const check={tunnel_id:'p',last_check:new Date().toISOString(),...latest};
BAL.health={balancer_id:pool.id,enabled:true,automatic_failover:true,interval_seconds:10,failure_threshold:3,
  checks:[check,{tunnel_id:'q',state:'healthy',alive:true,failures:0,error:''},{tunnel_id:'f',state:'failed',alive:false,failures:3,error:'timeout'}]};
renderBalancerHealth();
assert.equal(balancerCanReturn(['p']),!disabled,'manual return requires a successful latest sample, not only debounced healthy/alive');
assert.equal(balancerCanReturn(),!disabled,'return-all requires a successful latest sample for every home');
assert.equal(balancerCanReturn(['q']),true,'an independently healthy home remains eligible');
assert.equal(element('balancer-return-all').disabled,disabled);
const buttons=[...element('balancer-health').innerHTML.matchAll(/<button\b([^>]*)>Вернуть группу<\/button>/g)];
assert.equal(buttons.length,2);
assert.equal(/\bdisabled\b/.test(buttons[0][1]),disabled,'home button follows the same eligibility as return-all');
assert.equal(/\bdisabled\b/.test(buttons[1][1]),false);
if(disabled){
  await returnBalancer(['p']);
  await returnBalancer();
  assert.equal(calls.length,0,'ineligible manual return never posts a request');
  assert.equal(confirmations.length,0);
}
assert.equal(BAL.health.failure_threshold,3,'manual eligibility does not change automatic failover debounce');
assert.equal(check.state,latest.state,'the server-reported state is not rewritten');
`)
		})
	}
}

func TestBalancersUIManualReturnExplainsDebouncedStatus(t *testing.T) {
	runBalancersUIJS(t, `
renderBalancerHealth();
const html=element('balancer-health').innerHTML;
assert.match(html,/последняя проверка была успешна: без ошибок и неудач подряд/);
assert.match(html,/«Работает».*порога автопереключения.*само по себе не разрешает возврат/);
`)
}

func TestBalancersUIDisconnectedStickyIsRetainedButNotClaimedActive(t *testing.T) {
	runBalancersUIJS(t, `
const pool={id:'pool',name:'Pool',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'}],tunnels:['p','f'].map(id=>({id,enabled:true,from_node_id:'hub'})),balancers:[pool]};
TAB='balancers'; BAL.loaded=true;
acceptBalancers({balancers:[pool],routing_available:true,automatic_failover_available:true,routing_enabled:false,active_balancer_ids:[]});
editBalancer(0);
responses.push({balancer_id:pool.id,node_id:'hub',mode:'sticky',active:false,routing_enabled:false,total_clients:1,
  groups:[{tunnel_id:'p',count:0,assigned_count:1,clients:[]}],fallback:{tunnel_id:'f',count:1,clients:[{id:'client',enabled:true,primary_tunnel_id:'p',effective_tunnel_id:'f'}]},blocked_clients:[]});
await previewBalancer();
assert.equal(BAL.error,'');
assert.equal(BAL.preview.mode,'sticky');
const html=element('balancer-preview').innerHTML;
assert.match(html,/Постоянные назначения.*sticky/);
assert.match(html,/Маршрутизация не подключена/);
assert.match(html,/сохранены.*не подключён/s);
assert.ok(!html.includes('Подключён к сохранённым маршрутам'));
assert.match(element('balancer-preview-button').textContent,/sticky/,'retained sticky assignments are not an initial preview');
assert.ok(outboundOptions('hub').includes('bal:pool'),'inactive is still a valid route target');
assert.equal(balancerCanReturn(),false);
`)
}

func TestBalancersUIRouteCheckKeepsConditionsAndOptionalWGSource(t *testing.T) {
	runBalancersUIJS(t, `
ST={nodes:[{id:'hub'}],inbounds:[{id:'wg',tag:'wg-in',node_id:'hub'}],clients:[],routes:[{id:'original',domain:['domain:example.test'],ip:['192.0.2.0/24'],outbound:'direct'}]};
TAB='check'; render();
assert.ok(element('view').innerHTML.includes('Source IP'));
assert.ok(element('view').innerHTML.includes('WireGuard'));
const values={cnode:'hub',cinbound:'wg-in',cuser:'',cdomain:'example.test',cip:'192.0.2.1',csource:'10.88.0.2',cport:'443',cnet:'tcp'};
for(const [id,value] of Object.entries(values)) element(id).value=value;
const routes=JSON.stringify(ST.routes);
responses.push({matched:true,rule_num:1,rule_name:'Original',outbound:'tun:physical',reason:'WG source'});
await checkRoute();
let query=new URL('http://panel.test'+calls[0].path).searchParams;
assert.equal(query.get('source'),'10.88.0.2');
for(const [field,input] of [['node','cnode'],['inbound','cinbound'],['domain','cdomain'],['ip','cip'],['port','cport'],['network','cnet']]) assert.equal(query.get(field),values[input]);
element('csource').value='';
responses.push({matched:false,outbound:'direct',reason:'No source'});
await checkRoute();
query=new URL('http://panel.test'+calls[1].path).searchParams;
assert.equal(query.get('source')||'','');
assert.equal(JSON.stringify(ST.routes),routes);
assert.ok(calls.every(c=>!c.method || c.method==='GET'));
`)
}

func TestBalancersUIReentryRefreshesActivationWithoutReplacingDrafts(t *testing.T) {
	runBalancersUIJS(t, `
const pool={id:'pool',name:'Pool',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'}],tunnels:['p','f'].map(id=>({id,enabled:true,from_node_id:'hub'})),balancers:[pool],routes:[{name:'unsaved-route',enabled:true,outbound:'bal:pool'}],dns:{root:'draft.zone'}};
BAL.loaded=true; TAB='balancers'; editBalancer(0); balancerName('Keep pool draft');
const draft=BAL.draft, base=BAL.base, routes=ST.routes, dns=ST.dns;
TAB='routes';
responses.push({balancers:[pool],routing_available:true,automatic_failover_available:true,active_balancer_ids:['pool'],routing_enabled:true});
await selectTab('balancers');
assert.equal(calls.length,1);
assert.equal(calls[0].path,'/api/balancers');
assert.equal(balancerActive('pool'),true);
assert.equal(BAL.draft,draft);
assert.equal(BAL.base,base);
assert.equal(BAL.draft.name,'Keep pool draft');
assert.equal(balancerDirty(),true);
assert.equal(ST.routes,routes);
assert.equal(ST.dns,dns);
assert.ok(element('view').innerHTML.includes('onclick="loadBalancers()"'),'refresh remains available without discarding editor');
assert.ok(!calls.some(c=>c.path==='/api/state' || c.path==='/api/apply'));
`)
}

func TestBalancersUILateListCannotUndoNewerServerMutation(t *testing.T) {
	runBalancersUIJS(t, `
const pool={id:'pool',name:'Old',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'}],tunnels:['p','f'].map(id=>({id,enabled:true,from_node_id:'hub'})),balancers:[pool],routes:[{name:'draft'}]};
TAB='balancers'; BAL.loaded=true; editBalancer(0); balancerName('Keep local draft');
let resolve;
globalThis.fetch=(path,opt={})=>{calls.push({path,...opt});return new Promise(r=>resolve=r);};
const pending=loadBalancers();
const newer={...pool,name:'New persisted config'};
acceptBalancers({balancers:[newer],routing_available:true,automatic_failover_available:true,active_balancer_ids:['pool']});
resolve({status:200,ok:true,text:async()=>JSON.stringify({balancers:[pool],routing_available:true,active_balancer_ids:[]})});
await pending;
assert.equal(ST.balancers[0].name,newer.name,'an old GET cannot roll back a newer CRUD response');
assert.equal(balancerActive('pool'),true);
assert.equal(BAL.draft.name,'Keep local draft');
assert.equal(ST.routes[0].name,'draft');
assert.equal(BAL.loading,false);
`)
}

func TestBalancersUIHealthRejectsLateResponseForChangedSavedConfiguration(t *testing.T) {
	runBalancersUIJS(t, `
const pool={id:'pool',name:'Pool',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'}],tunnels:['p','f'].map(id=>({id,enabled:true,from_node_id:'hub'})),balancers:[pool],routes:[{name:'draft'}]};
TAB='balancers'; BAL.loaded=true;
acceptBalancers({balancers:[pool],routing_available:true,automatic_failover_available:true,active_balancer_ids:['pool']});
editBalancer(0);
const draft=BAL.draft;
let resolve;
globalThis.fetch=(path,opt={})=>{calls.push({path,...opt});return new Promise(r=>resolve=r);};
const pending=loadBalancerHealth();
acceptBalancers({balancers:[{...pool,probe_urls:['https://different.test']}],routing_available:true,automatic_failover_available:true,active_balancer_ids:['pool']});
resolve({status:200,ok:true,text:async()=>JSON.stringify({balancer_id:'pool',enabled:true,automatic_failover:true,interval_seconds:10,failure_threshold:3,checks:[{tunnel_id:'p',state:'healthy',alive:true,failures:0}]})});
await pending;
assert.equal(BAL.health,null,'a health result for superseded saved config must never enable return');
assert.equal(balancerDirty(),true,'old draft is no longer the saved configuration');
assert.equal(BAL.draft,draft,'refresh cannot replace even a previously clean editor draft');
assert.equal(BAL.draft.probe_urls,undefined);
assert.equal(element('balancer-return-all').disabled,true);
assert.match(element('balancer-health').innerHTML,/Сначала сохраните/);
assert.equal(ST.routes[0].name,'draft');
`)
}

func TestBalancersUIActiveConfigSaveRefreshesApplyWithoutSavingCore(t *testing.T) {
	runBalancersUIJS(t, `
const pool={id:'pool',name:'Pool',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'}],tunnels:['p','f'].map(id=>({id,enabled:true,from_node_id:'hub'})),balancers:[pool],routes:[{name:'unsaved-route'}],clients:[{id:'client',uuid:'keep'}]};
TAB='balancers'; BAL.loaded=true;
acceptBalancers({balancers:[pool],routing_available:true,automatic_failover_available:true,active_balancer_ids:['pool']});
editBalancer(0); balancerName('Renamed');
responses.push({balancers:[{...pool,name:'Renamed'}],routing_available:true,automatic_failover_available:true,active_balancer_ids:['pool']},
  {running:false,nodes:[{node_id:'hub',ok:false,err:'target apply failed'}]});
await saveBalancer();
assert.equal(BAL.error,'');
assert.equal(calls.length,2,'optional missing apply report is read through the existing header API');
assert.equal(calls[0].path,'/api/balancers/pool');
assert.equal(calls[0].method,'PUT');
assert.equal(calls[1].path,'/api/apply');
assert.ok(!calls[1].method || calls[1].method==='GET');
assert.match(element('apply').textContent,/не применилось/);
assert.equal(ST.routes[0].name,'unsaved-route');
assert.equal(ST.clients[0].uuid,'keep');
assert.ok(!calls.some(c=>c.path==='/api/state' || c.path==='/api/apply' && c.method==='POST'));
`)
}

func TestBalancersUIActivationChangeInvalidatesInFlightAssignmentSnapshot(t *testing.T) {
	runBalancersUIJS(t, `
const pool={id:'pool',name:'Pool',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'}],tunnels:['p','f'].map(id=>({id,enabled:true,from_node_id:'hub'})),balancers:[pool]};
TAB='balancers'; BAL.loaded=true;
acceptBalancers({balancers:[pool],routing_available:true,automatic_failover_available:true,active_balancer_ids:['pool']});
editBalancer(0);
let resolve;
globalThis.fetch=(path,opt={})=>{calls.push({path,...opt});return new Promise(r=>resolve=r);};
const pending=previewBalancer();
acceptBalancers({balancers:[pool],routing_available:true,automatic_failover_available:true,active_balancer_ids:[]});
resolve({status:200,ok:true,text:async()=>JSON.stringify({balancer_id:'pool',node_id:'hub',mode:'sticky',active:true,routing_enabled:true,total_clients:0,groups:[],blocked_clients:[]})});
await pending;
assert.equal(balancerActive('pool'),false);
assert.equal(BAL.preview,null,'old active snapshot must not be shown after server-list disconnection');
assert.ok(!element('balancer-preview').innerHTML.includes('Подключён к сохранённым маршрутам'));
assert.equal(BAL.previewLoading,false);
assert.equal(BAL.draft.id,'pool');
`)
}

func TestBalancersUIReturnAllUsesEmptyIDsAndRefreshesDesiredAndApply(t *testing.T) {
	runBalancersUIJS(t, `
const pool={id:'pool',name:'Pool',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'}],tunnels:['p','f'].map(id=>({id,enabled:true,from_node_id:'hub'})),balancers:[pool],routes:[]};
TAB='balancers'; BAL.loaded=true;
acceptBalancers({balancers:[pool],routing_available:true,automatic_failover_available:true,active_balancer_ids:['pool']});
editBalancer(0);
BAL.health={balancer_id:'pool',enabled:true,automatic_failover:true,interval_seconds:10,failure_threshold:3,checks:[{tunnel_id:'p',state:'healthy',alive:true,failures:0}]};
renderBalancerFeedback();
assert.equal(element('balancer-return-all').disabled,false);
const originalFetch=fetch; let resolve;
globalThis.fetch=(path,opt={})=>{
  if(path.endsWith('/return')){calls.push({path,...opt});return new Promise(r=>resolve=r);}
  return originalFetch(path,opt);
};
const pending=returnBalancer();
assert.equal(BAL.busy,true);
assert.equal(element('balancer-return-all').disabled,true);
assert.deepEqual(JSON.parse(calls[0].body),{primary_tunnel_ids:[]});
await returnBalancer();
assert.equal(calls.length,1);
responses.push({running:false,nodes:[{node_id:'hub',ok:true}]},
  {balancer_id:'pool',node_id:'hub',mode:'sticky',active:true,routing_enabled:true,total_clients:0,groups:[],fallback:{tunnel_id:'f',count:0,clients:[]},blocked_clients:[]});
resolve({status:200,ok:true,text:async()=>JSON.stringify({balancers:[pool],routing_available:true,automatic_failover_available:true,active_balancer_ids:['pool']})});
await pending;
assert.deepEqual(calls.map(c=>c.path),['/api/balancers/pool/return','/api/apply','/api/balancers/pool/preview']);
assert.equal(BAL.busy,false);
assert.equal(BAL.error,'');
assert.equal(BAL.preview.mode,'sticky');
assert.match(element('apply').textContent,/применено/);
assert.match(element('balancer-preview').innerHTML,/сохранённые желаемые назначения/);
`)
}

func TestBalancersUICheckRefreshesHeaderAndDesiredAssignmentsWithoutCoreSave(t *testing.T) {
	runBalancersUIJS(t, `
const pool={id:'pool',name:'Pool',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
ST={nodes:[{id:'hub'}],tunnels:['p','f'].map(id=>({id,enabled:true,from_node_id:'hub'})),balancers:[pool],routes:[{name:'unsaved'}]};
TAB='balancers'; BAL.loaded=true;
acceptBalancers({balancers:[pool],routing_available:true,automatic_failover_available:true,active_balancer_ids:['pool']});
editBalancer(0);
responses.push({balancer_id:'pool',enabled:true,automatic_failover:true,interval_seconds:10,failure_threshold:3,checks:[{tunnel_id:'p',state:'failed',alive:false,failures:3},{tunnel_id:'f',state:'healthy',alive:true,failures:0}]},
  {running:false,nodes:[{node_id:'hub',ok:false,err:'failed to apply fallback'}]},
  {balancer_id:'pool',node_id:'hub',mode:'sticky',active:true,routing_enabled:true,total_clients:1,groups:[{tunnel_id:'p',count:0,assigned_count:1,clients:[]}],fallback:{tunnel_id:'f',count:1,clients:[{id:'client',enabled:true,primary_tunnel_id:'p',effective_tunnel_id:'f'}]},blocked_clients:[]});
await loadBalancerHealth(true);
assert.deepEqual(calls.map(c=>c.path),['/api/balancers/pool/check','/api/apply','/api/balancers/pool/preview']);
assert.equal(calls[0].method,'POST');
assert.match(element('apply').textContent,/не применилось/);
assert.equal(BAL.preview.fallback.count,1);
assert.match(element('balancer-preview').innerHTML,/сохранённые желаемые назначения/);
assert.equal(ST.routes[0].name,'unsaved');
assert.ok(!calls.some(c=>c.path==='/api/state' || c.path==='/api/apply' && c.method==='POST'));
`)
}

func TestApplyUIBarAllSkippedIsNeutral(t *testing.T) {
	runBalancersUIJS(t, `
APPLY={running:false,nodes:[
  {node_id:'hub',ok:false,skipped:true,output:'Apply disabled (--apply=off)'},
  {node_id:'exit',ok:true,skipped:true}]};
renderApplyBar();
assert.equal(element('apply').textContent,'Применение пропущено');
assert.equal(element('apply').className,'pill','skipped nodes are not a green success or an error');
assert.ok(!applyText().includes('✓'),'even ok=true does not override skipped in node details');
`)
}

func TestApplyUIPollAllSkippedDoesNotToastSuccess(t *testing.T) {
	runBalancersUIJS(t, `
const state={nodes:[],inbounds:[],clients:[],tunnels:[],routes:[]};
responses.push({running:false,nodes:[
  {node_id:'hub',ok:false,skipped:true},
  {node_id:'exit',ok:true,skipped:true}]},state);
await pollApply();
assert.equal(TOAST,'Применение пропущено','poll completion must not toast applied when all nodes were skipped');
assert.equal(TOASTERR,false);
assert.equal(element('apply').className,'pill');
assert.deepEqual(calls.map(c=>c.path),['/api/apply','/api/state']);
assert.deepEqual(ST,state,'completion still reloads saved state');
`)
}

func TestApplyUIBarMixedResultsCountOnlyAppliedNodes(t *testing.T) {
	runBalancersUIJS(t, `
APPLY={running:false,nodes:[
  {node_id:'hub',ok:true},{node_id:'exit',ok:true},
  {node_id:'disabled',ok:true,skipped:true},{node_id:'offline',ok:false,skipped:true}]};
renderApplyBar();
assert.equal(element('apply').textContent,'✓ применено: 2 · пропущено: 2');
assert.equal(element('apply').className,'pill ok','real successes remain successful, with skips explicitly separated');
`)
}

func TestApplyUIPollMixedResultsCountOnlyAppliedNodes(t *testing.T) {
	runBalancersUIJS(t, `
responses.push({running:false,nodes:[
  {node_id:'hub',ok:true},
  {node_id:'disabled',ok:true,skipped:true},{node_id:'offline',ok:false,skipped:true}]},
  {nodes:[],inbounds:[],clients:[],tunnels:[],routes:[]});
await pollApply();
assert.equal(TOAST,'применено: 1 · пропущено: 2','skipped nodes must not be included in the applied count');
assert.equal(TOASTERR,false);
assert.equal(element('apply').textContent,'✓ применено: 1 · пропущено: 2');
`)
}

func TestApplyUINodeSkippedDoesNotToastSuccess(t *testing.T) {
	runBalancersUIJS(t, `
const state={nodes:[{id:'hub',name:'Hub'}],inbounds:[],clients:[],tunnels:[],routes:[]};
ST=state;
const result={node_id:'hub',ok:true,skipped:true,output:'Apply disabled (--apply=off)'};
responses.push({node:result},state,{running:false,nodes:[result]});
await applyNode(0);
await new Promise(setImmediate);
assert.equal(TOAST,'Применение пропущено на Hub','node-specific apply must inspect the skipped result even when ok=true');
assert.equal(TOASTERR,false);
assert.equal(element('apply').className,'pill');
assert.deepEqual(calls.map(c=>c.path),['/api/apply','/api/state','/api/apply']);
assert.equal(calls[0].method,'POST');
assert.deepEqual(JSON.parse(calls[0].body),{node:'hub'});
`)
}

func TestApplyUIBarPreservesRunningSuccessAndErrors(t *testing.T) {
	runBalancersUIJS(t, `
for(const [report,text,css] of [
  [null,'','pill'],
  [{running:false,nodes:[]},'','pill'],
  [{running:true,nodes:[{node_id:'hub',ok:true,skipped:true}]},'⟳ применяю…','pill run'],
  [{running:false,nodes:[{node_id:'hub',ok:true},{node_id:'exit',ok:true}]},'✓ применено','pill ok'],
  [{running:false,nodes:[{node_id:'hub',ok:false,err:'SSH denied'},{node_id:'exit',ok:true,skipped:true}]},'✗ не применилось: 1 · подробности','pill err']
]){
  APPLY=report; renderApplyBar();
  assert.equal(element('apply').textContent,text);
  assert.equal(element('apply').className,css);
}
`)
}

func TestApplyUIPollPreservesSuccessAndErrors(t *testing.T) {
	runBalancersUIJS(t, `
const state={nodes:[],inbounds:[],clients:[],tunnels:[],routes:[]};
for(const [nodes,text,isError] of [
  [[{node_id:'hub',ok:true}],'применено ✓',false],
  [[{node_id:'hub',name:'Hub',ok:false,err:'SSH denied'}],'применено не всё:\nHub: SSH denied',true],
  [[{node_id:'hub',name:'Hub',ok:false,err:'SSH denied'},{node_id:'exit',ok:true,skipped:true}],
    'применено не всё:\nHub: SSH denied',true]
]){
  responses.push({running:false,nodes},state);
  await pollApply();
  assert.equal(TOAST,text);
  assert.equal(TOASTERR,isError,'skips must not mask real failures or turn success into an error');
}
`)
}

func TestApplyUINodePreservesSuccessAndErrors(t *testing.T) {
	runBalancersUIJS(t, `
const state={nodes:[{id:'hub',name:'Hub'}],inbounds:[],clients:[],tunnels:[],routes:[]};
ST=state;
responses.push({node:{node_id:'hub',ok:true}},state,{running:false,nodes:[{node_id:'hub',ok:true}]});
await applyNode(0);
await new Promise(setImmediate);
assert.equal(TOAST,'применено на Hub');
assert.equal(TOASTERR,false);
assert.equal(element('apply').className,'pill ok');
const originalFetch=fetch;
globalThis.fetch=async(path,opt={})=>{
  if(path==='/api/apply' && opt.method==='POST'){
    calls.push({path,...opt});
    return {status:422,ok:false,text:async()=>JSON.stringify({error:'SSH denied',node:{node_id:'hub',ok:false,err:'SSH denied'}})};
  }
  return originalFetch(path,opt);
};
responses.push(state,{running:false,nodes:[{node_id:'hub',ok:false,err:'SSH denied'}]});
await applyNode(0);
await new Promise(setImmediate);
assert.equal(TOAST,'не применилось:\nSSH denied');
assert.equal(TOASTERR,true);
assert.equal(element('apply').className,'pill err');
`)
}

// Exercise the embedded vanilla JS without a browser/server or extra packages.
// The document double only provides render targets; assertions inspect real
// draft transitions, fetch payloads, and escaped semantic markup.
func runBalancersUIJS(t *testing.T, body string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is unavailable; embedded markup checks still run")
	}
	b, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	_, script, ok := strings.Cut(string(b), "<script>")
	if !ok {
		t.Fatal("index script is missing")
	}
	script, _, _ = strings.Cut(script, "</script>")
	script = strings.TrimSuffix(strings.TrimSpace(script), "boot();")
	prelude := `
const assert = require('node:assert/strict');
const elements = new Map();
function element(id){
  if(!elements.has(id)) elements.set(id, {id, innerHTML:'', textContent:'', disabled:false,
    value:'', hidden:false, querySelectorAll:()=>[], focus(){document.activeElement=this;}});
  return elements.get(id);
}
globalThis.document = {getElementById:element, querySelectorAll:()=>[], body:{appendChild(){}},
  createElement:()=>({remove(){}}), activeElement:null};
globalThis.setTimeout = ()=>0;
let calls = [], responses = [], confirmations = [], allowConfirm = true;
globalThis.confirm = message => {confirmations.push(message); return allowConfirm;};
globalThis.fetch = async (path, opt={}) => {
  calls.push({path, ...opt});
  assert.ok(responses.length, 'unexpected request: '+path);
  const result = responses.shift();
  return {status:200, ok:true, text:async()=>JSON.stringify(result)};
};
`
	cmd := exec.Command(node, "-")
	cmd.Stdin = strings.NewReader(prelude + script + "\n(async()=>{\n" + body + "\n})().then(()=>console.log('balancers-ui:ok')).catch(e=>{console.error(e);process.exitCode=1;});")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("embedded UI behavior failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "balancers-ui:ok") {
		t.Fatalf("embedded UI exited before completing its assertions:\n%s", out)
	}
}

func TestBalancersUINodeChangeClearsOnlyConfirmedDraft(t *testing.T) {
	runBalancersUIJS(t, `
const saved = {id:'bal-1',name:'Existing',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
ST = {nodes:[{id:'hub'},{id:'other'}], tunnels:[
  {id:'p',name:'Primary',enabled:true,from_node_id:'hub'},
  {id:'f',name:'Fallback',enabled:true,from_node_id:'hub'},
  {id:'off',name:'Disabled',enabled:false,from_node_id:'hub'},
  {id:'remote',name:'Remote',enabled:true,from_node_id:'other'}], balancers:[saved]};
TAB = 'balancers'; BAL.loaded = true;
editBalancer(0);
assert.deepEqual(balancerTunnels('hub').map(t=>t.id), ['p','f']);
assert.ok(!element('balancer-primary').innerHTML.includes('value="off"'));
assert.ok(!element('balancer-primary').innerHTML.includes('value="remote"'));
assert.ok(!element('balancer-fallback').innerHTML.includes('value="p"'));
const beforeHTML = element('view').innerHTML, beforeChoices = element('balancer-primary').innerHTML;
element('balancer-name').focus();
balancerName('Typed without losing focus');
assert.equal(element('view').innerHTML, beforeHTML);
assert.equal(element('balancer-primary').innerHTML, beforeChoices);
assert.equal(document.activeElement, element('balancer-name'));
assert.equal(saved.name, 'Existing');
allowConfirm = false;
const select = {value:'other'};
balancerNode(select);
assert.equal(BAL.draft.node_id, 'hub', 'cancelled node change must retain draft');
assert.equal(select.value, 'hub');
assert.deepEqual(BAL.draft.primary_tunnel_ids, ['p']);
assert.equal(BAL.draft.fallback_tunnel_id, 'f');
allowConfirm = true; select.value = 'other';
balancerNode(select);
assert.equal(BAL.draft.node_id, 'other');
assert.deepEqual(BAL.draft.primary_tunnel_ids, []);
assert.equal(BAL.draft.fallback_tunnel_id, '');
assert.match(BAL.notice, /очищ/i);
assert.deepEqual(saved.primary_tunnel_ids, ['p']);
assert.equal(saved.fallback_tunnel_id, 'f');
assert.equal(saved.node_id, 'hub');
assert.equal(calls.length, 0, 'node changes only affect local draft');
assert.deepEqual(balancerTunnels('other').map(t=>t.id), ['remote']);
assert.ok(!element('balancer-primary').innerHTML.includes('value="p"'));
await saveBalancer();
assert.match(BAL.error, /основной/);
assert.equal(calls.length, 0);
balancerPrimary({value:'remote',checked:true});
balancerFallback('remote');
assert.equal(BAL.draft.fallback_tunnel_id, '', 'reserve cannot also be primary');
balancerPrimary({value:'off',checked:true});
assert.deepEqual(BAL.draft.primary_tunnel_ids, ['remote']);
`)
}

func TestBalancersUIPreviewIsSavedReadonlyEscapedAndInvalidated(t *testing.T) {
	runBalancersUIJS(t, `
const hostile = '<img src=x onerror="alert(1)">';
const saved = {id:'bal/<id>',name:hostile,node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
ST = {nodes:[{id:'hub',name:hostile}], tunnels:[
  {id:'p',name:hostile,enabled:true,from_node_id:'hub'},
  {id:'f',name:'Reserve',enabled:true,from_node_id:'hub'}], balancers:[saved], clients:[]};
TAB = 'balancers'; BAL.loaded = true;
editBalancer(0);
assert.ok(!element('view').innerHTML.includes(hostile));
assert.ok(element('view').innerHTML.includes(esc(hostile)));
assert.ok(!element('balancer-primary').innerHTML.includes(hostile));
const preview = {balancer_id:saved.id,node_id:'hub',mode:'preview',routing_enabled:false,total_clients:2,
  groups:[{tunnel_id:'p',tunnel_name:hostile,count:2,clients:[
    {id:'client/<id>',email:hostile,enabled:false,expired:true},
    {id:'client-2',email:'normal@example.test',enabled:true,expired:false}]}],
  fallback:{tunnel_id:'f',tunnel_name:'Reserve',count:0,clients:[]}};
responses.push(preview);
await previewBalancer();
assert.equal(calls[0].path, '/api/balancers/'+encodeURIComponent(saved.id)+'/preview');
assert.ok(!calls[0].method || calls[0].method==='GET');
assert.equal(calls[0].body, undefined);
const html = element('balancer-preview').innerHTML;
assert.match(html, /Предпросмотр первоначального распределения/);
assert.ok(html.includes(esc(hostile)));
assert.ok(!html.includes(hostile), 'names and email must never be raw HTML');
assert.ok(html.includes('client/&lt;id&gt;'));
assert.match(html, /выключен/);
assert.match(html, /срок истёк/);
assert.match(html, /0 клиентов/);
assert.match(html, /включённым инбаундам/);
assert.match(html, /один раз/);
balancerName('Unsaved');
assert.equal(BAL.preview, null);
assert.ok(!element('balancer-preview').innerHTML.includes('normal@example.test'));
assert.match(element('balancer-preview').innerHTML, /Сначала сохраните/);
assert.equal(element('balancer-preview-button').disabled, true);
await previewBalancer();
assert.equal(calls.length, 1, 'dirty preview must never fetch a saved result as if current');
balancerName(saved.name);
const originalFetch = fetch;
let resolve;
globalThis.fetch = (path,opt={})=>{calls.push({path,...opt});return new Promise(r=>{resolve=r;});};
const pending = previewBalancer();
balancerName('Changed during request');
resolve({status:200,ok:true,text:async()=>JSON.stringify(preview)});
await pending;
assert.equal(BAL.preview, null, 'late response for an old draft must be discarded');
assert.ok(!element('balancer-preview').innerHTML.includes('normal@example.test'));
globalThis.fetch = originalFetch;
balancerName(saved.name);
responses.push({...preview,total_clients:0,groups:[{tunnel_id:'p',tunnel_name:'Primary',count:0,clients:[]}]});
await previewBalancer();
assert.match(element('balancer-preview').innerHTML, /Нет клиентов/);
assert.match(element('balancer-preview').innerHTML, /0 клиентов/);
assert.ok(!calls.some(c=>c.path==='/api/state' || c.path==='/api/apply'));
`)
}

func TestBalancersUIEmptyStateDoesNotCreateUnsaveableDraft(t *testing.T) {
	runBalancersUIJS(t, `
ST = {nodes:[],tunnels:[],clients:[],balancers:[]};
TAB = 'balancers'; BAL.loaded = true;
render();
assert.match(element('view').innerHTML, /Нет узлов/);
assert.equal(element('balancer-new').disabled, true, 'create stays disabled with zero nodes');
editBalancer();
assert.equal(BAL.draft, null);
assert.equal(calls.length, 0);
ST.nodes.push({id:'hub'});
render();
assert.equal(element('balancer-new').disabled, false);
editBalancer();
assert.match(element('balancer-primary').innerHTML, /нет включённых исходящих туннелей/);
balancerName('No tunnels yet');
await saveBalancer();
assert.match(BAL.error, /основной/);
assert.equal(calls.length, 0);
assert.equal(element('balancer-preview-button').disabled, true);
`)
}

func TestBalancersUIErrorsKeepDraftAndSharedState(t *testing.T) {
	runBalancersUIJS(t, `
const saved = {id:'bal-1',name:'Saved',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
ST = {nodes:[{id:'hub'}], tunnels:[
  {id:'p',enabled:true,from_node_id:'hub'}, {id:'f',enabled:true,from_node_id:'hub'}],
  balancers:[saved], dns:{root:'unsaved.zone'}};
TAB = 'balancers'; BAL.loaded = true;
editBalancer(0); balancerName('Keep this draft');
const originalState = ST, originalBalancers = ST.balancers;
const message = 'Rejected <img src=x onerror=alert(1)>';
globalThis.fetch = async (path,opt={})=>{
  calls.push({path,...opt});
  return {status:400,ok:false,text:async()=>JSON.stringify({error:message})};
};
await saveBalancer();
assert.equal(BAL.busy, false);
assert.equal(BAL.draft.name, 'Keep this draft');
assert.equal(ST, originalState);
assert.equal(ST.balancers, originalBalancers);
assert.equal(ST.balancers[0].name, 'Saved');
assert.equal(ST.dns.root, 'unsaved.zone');
assert.ok(element('balancer-error').textContent.includes(message));
assert.equal(calls.length, 1);
await deleteBalancer(0);
assert.equal(BAL.draft.name, 'Keep this draft');
assert.equal(ST.balancers, originalBalancers);
BAL.loaded = false;
await loadBalancers();
assert.ok(BAL.loadError.includes(message));
assert.ok(element('view').innerHTML.includes(esc(message)));
assert.ok(!element('view').innerHTML.includes(message));
assert.match(element('view').innerHTML, /Повторить/);
assert.equal(ST.dns.root, 'unsaved.zone');
assert.ok(!calls.some(c=>c.path==='/api/state' || c.path==='/api/apply'));
`)
}

func TestBalancersUICreateUsesExplicitIDWithStaleList(t *testing.T) {
	runBalancersUIJS(t, `
ST = {nodes:[{id:'hub'}], tunnels:[
  {id:'p',enabled:true,from_node_id:'hub'}, {id:'f',enabled:true,from_node_id:'hub'}], balancers:[]};
TAB = 'balancers'; BAL.loaded = true;
editBalancer();
balancerName('Identical');
balancerPrimary({value:'p',checked:true});
balancerFallback('f');
const a = {id:'bal/A',name:'Identical',node_id:'hub',primary_tunnel_ids:['p'],fallback_tunnel_id:'f'};
const b = {...a,id:'bal/B'};
responses.push({balancers:[a,b],created_id:b.id,routing_enabled:false});
await saveBalancer();
assert.equal(calls[0].method, 'POST');
assert.equal(BAL.error, '');
assert.equal(BAL.draft.id, b.id, 'stale empty list must not make identical config A look like newly created B');
balancerName('Only B renamed');
responses.push({balancers:[a,{...b,name:'Only B renamed'}],routing_enabled:false});
await saveBalancer();
assert.equal(calls[1].method, 'PUT');
assert.equal(calls[1].path, '/api/balancers/'+encodeURIComponent(b.id), 'the next edit must target exactly the POST created_id');
assert.equal(BAL.draft.id, b.id, 'PUT preserves the path identity without a created_id');
assert.equal(BAL.error, '');
assert.equal(ST.balancers[0].name, 'Identical');
assert.equal(ST.balancers[1].name, 'Only B renamed');
assert.equal(balancerDirty(), false);
assert.ok(!calls.some(c=>c.path==='/api/state' || c.path==='/api/apply'));
`)
}

func TestBalancersUICreateWithoutExplicitIDDoesNotGuess(t *testing.T) {
	runBalancersUIJS(t, `
ST = {nodes:[{id:'hub'}], tunnels:[
  {id:'p',enabled:true,from_node_id:'hub'}, {id:'f',enabled:true,from_node_id:'hub'}], balancers:[]};
TAB = 'balancers'; BAL.loaded = true;
editBalancer();
balancerName('Keep draft');
balancerPrimary({value:'p',checked:true});
balancerFallback('f');
const draft = {...BAL.draft,primary_tunnel_ids:[...BAL.draft.primary_tunnel_ids]};
responses.push({balancers:[{...draft,id:'bal/ambiguous'}],routing_enabled:false});
await saveBalancer();
assert.ok(BAL.error, 'POST without created_id must report an error rather than infer identity from contents');
assert.deepEqual(BAL.draft, draft, 'an ambiguous POST response must not bind the draft to any returned row');
assert.equal(BAL.base, null);
assert.equal(BAL.busy, false);
assert.equal(BAL.notice, '');
assert.equal(element('balancer-preview-button').disabled, true);
await previewBalancer();
assert.equal(calls.length, 1, 'ambiguous identity must not permit saved preview');
`)
}

func TestBalancersUICRUDPreservesOtherDrafts(t *testing.T) {
	runBalancersUIJS(t, `
ST = {nodes:[{id:'hub',name:'Hub'}], tunnels:[
  {id:'primary-id',name:'renamable-primary',from_node_id:'hub',enabled:true},
  {id:'fallback-id',name:'renamable-fallback',from_node_id:'hub',enabled:true}],
  routes:[{name:'unsaved route',outbound:'direct'}], dns:{root:'unsaved.zone'}, balancers:[]};
TAB = 'balancers';
const nodes = ST.nodes, routes = ST.routes, dns = ST.dns, originalState = ST;
responses.push({balancers:[],routing_enabled:false});
await loadBalancers();
assert.equal(calls[0].path, '/api/balancers');
editBalancer();
assert.equal(BAL.draft.id, '');
balancerName('First');
balancerPrimary({value:'primary-id',checked:true});
balancerFallback('fallback-id');
assert.deepEqual(ST.balancers, [], 'new draft must not enter shared persisted state');
const id = 'bal/server-id';
const saved = {id,name:'First',node_id:'hub',primary_tunnel_ids:['primary-id'],fallback_tunnel_id:'fallback-id'};
responses.push({balancers:[saved],created_id:id,routing_enabled:false});
await saveBalancer();
assert.equal(calls[1].path, '/api/balancers');
assert.equal(calls[1].method, 'POST');
assert.deepEqual(JSON.parse(calls[1].body), {name:'First',node_id:'hub',primary_tunnel_ids:['primary-id'],fallback_tunnel_id:'fallback-id'});
assert.equal(BAL.draft.id, id, 'ID comes from backend');
assert.equal(ST, originalState);
assert.equal(ST.nodes, nodes);
assert.equal(ST.routes, routes);
assert.equal(ST.dns, dns);
assert.equal(ST.routes[0].name, 'unsaved route');
assert.equal(ST.dns.root, 'unsaved.zone');
balancerName('Renamed');
assert.equal(ST.balancers[0].name, 'First', 'editing does not mutate saved config');
responses.push({balancers:[{...saved,name:'Renamed'}],routing_enabled:false});
await saveBalancer();
assert.equal(calls[2].path, '/api/balancers/'+encodeURIComponent(id));
assert.equal(calls[2].method, 'PUT');
assert.equal(JSON.parse(calls[2].body).name, 'Renamed');
assert.equal(JSON.parse(calls[2].body).id, undefined);
assert.equal(balancerDirty(), false);
await save();
assert.equal(calls.length, 3, 'header save cannot call core PUT/apply');
assert.equal(element('global-save').disabled, true);
allowConfirm = false;
await deleteBalancer(0);
assert.equal(calls.length, 3, 'cancelled deletion does not send requests');
allowConfirm = true;
responses.push({balancers:[],routing_enabled:false});
await deleteBalancer(0);
assert.equal(calls[3].path, '/api/balancers/'+encodeURIComponent(id));
assert.equal(calls[3].method, 'DELETE');
assert.ok(confirmations.length >= 2);
assert.deepEqual(ST.balancers, []);
assert.equal(ST.routes, routes);
assert.equal(ST.dns, dns);
assert.equal(BAL.draft, null);
assert.ok(!calls.some(c=>c.path==='/api/state' || c.path==='/api/apply'));
assert.deepEqual(outboundOptions('hub'), ['direct','block','tun:renamable-primary','tun:renamable-fallback']);
`)
}
