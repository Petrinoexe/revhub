package api

import "testing"

func TestApplyUIUnchangedScopedSaveIsNeutral(t *testing.T) {
	runBalancersUIJS(t, `
const report={running:false,reason:'save',finished_at:'2026-12-09T15:00:00Z',nodes:[]};
APPLY=report;
renderApplyBar();
assert.equal(element('apply').textContent,'Нет изменений для применения');
assert.equal(element('apply').className,'pill');
responses.push(report,{nodes:[],inbounds:[],clients:[],tunnels:[],routes:[]});
await pollApply();
assert.equal(TOAST,'Нет изменений для применения');
assert.equal(TOASTERR,false);
assert.ok(!applyText().includes('✓'));
`)
}
