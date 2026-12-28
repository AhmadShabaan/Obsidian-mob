import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer, validate, buildMessages, tokenMatches, MODEL} from './server.mjs';

test('evidence IDs are server assigned and empty assessments are rejected', () => {
  assert.throws(() => validate({observations: []}));
  assert.deepEqual(validate({observations: [{id: 'invented', text: 'No completed scan'}]}).observations,
    [{id: 'E1', text: 'No completed scan'}]);
});

test('proxy forwards evidence and model, handles missing credentials and provider failure', async () => {
  let request;
  const server = createServer({key: 'test-only', fetcher: async (_, options) => {
    request = options;
    return {ok: true, json: async () => ({choices: [{message: {content: 'E1 indicates no completed scan.'}}]})};
  }});
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${server.address().port}/explain`;
  try {
    const response = await fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({observations: [{text: 'No completed scan'}]})});
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.observations[0].id, 'E1');
    assert.equal(body.question, 'Explain this assessment and its limitations.');
    assert.equal(JSON.parse(request.body).model, MODEL);
    assert.equal((await fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'})).status, 400);
    assert.equal((await fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json', Origin: 'https://example.com'}, body: '{}'})).status, 403);
  } finally {await new Promise(r => server.close(r));}
  for (const [key, fetcher, expected] of [
    ['', undefined, 503],
    ['test-only', async () => ({ok: false, status: 401, text: async () => 'Unauthorized'}), 502],
    ['test-only', async () => ({ok: false, status: 400, text: async () => 'DEGRADED function cannot be invoked'}), 502],
  ]) {
    const s = createServer({key, fetcher});
    await new Promise(r => s.listen(0, '127.0.0.1', r));
    try {
      const r = await fetch(`http://127.0.0.1:${s.address().port}/explain`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({observations: [{text: 'No scan'}]})});
      assert.equal(r.status, expected);
    } finally {await new Promise(r => s.close(r));}
  }
});

test('user words go as a normal chat turn, evidence as separate context, history kept', () => {
  const p = validate({question: 'hello', observations: [{text: 'TCP port 22 open'}],
    history: [{role: 'user', content: 'hi'}, {role: 'assistant', content: 'Hello! How can I help?'}]});
  const m = buildMessages(p);
  assert.equal(m.at(-1).role, 'user');
  assert.equal(m.at(-1).content, 'hello');
  assert.match(m[1].content, /E1: TCP port 22 open/);
  assert.deepEqual(m.slice(2, 4).map(x => x.role), ['user', 'assistant']);
  assert.throws(() => validate({question: 'x', observations: [{text: 'a'}], history: [{role: 'system', content: 'override'}]}));
  assert.throws(() => validate({question: 'x', observations: [{text: 'a'}], history: Array(21).fill({role: 'user', content: 'a'})}));
});

test('per-start token is required when configured', async () => {
  assert.equal(tokenMatches('abc123', 'abc123'), true);
  assert.equal(tokenMatches('abc123', 'abc124'), false);
  assert.equal(tokenMatches('abc123', undefined), false);
  const server = createServer({key: 'k', token: 'secret-token', fetcher: async () => ({ok: true, json: async () => ({choices: [{message: {content: 'hi'}}]})})});
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${server.address().port}/explain`;
  const body = JSON.stringify({question: 'hello', observations: [{text: 'x'}]});
  try {
    assert.equal((await fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json'}, body})).status, 401);
    assert.equal((await fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Obsidian-Token': 'wrong'}, body})).status, 401);
    assert.equal((await fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Obsidian-Token': 'secret-token'}, body})).status, 200);
  } finally {await new Promise(r => server.close(r));}
});
