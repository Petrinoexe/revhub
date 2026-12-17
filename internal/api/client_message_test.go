package api

import "testing"

func TestClientApplyMessage(t *testing.T) {
	runBalancersUIJS(t, `
assert.equal(applyMessage({err:null,output:'core configuration changed'}),'Сохранено, но не применено');
assert.equal(applyMessage({err:'core configuration changed',output:null}),'Сохранено, но не применено');
assert.equal(applyMessage({err:'some error',output:'other text'}),'some error');
`)
}
