package api

import (
	"os/exec"
	"strings"
	"testing"
)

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

func TestBalancersUIHasIsolatedStageOneTab(t *testing.T) {
	b, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(b)
	for _, want := range []string{
		"['balancers','Балансировщики']",
		`id="global-save"`,
		"if(TAB==='balancers')",
		"Этап 1: настройки и предпросмотр. Балансировщик ещё не подключается к маршрутам. Сохранение не применяет Xray и не меняет конфиги клиентов",
		"Используйте кнопку сохранения в форме балансировщика",
		`id="balancer-editor"`,
		`id="balancer-list"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("stage-one UI is missing %q", want)
		}
	}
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
