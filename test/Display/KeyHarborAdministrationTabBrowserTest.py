from pathlib import Path
import json, os, re, subprocess, sys
from playwright.sync_api import sync_playwright, expect
from KeyHarborAdministrationGridBrowserTest import ROOT, ASSETS, GRID, DIALOG, DROPDOWN, KH, HOST, OUTPUT, fixture, module_sources, MOCK

# The real TabControl template owns fetching, insertion, script execution and removal.
# Only the network boundary is simulated. Fragment links keep the isolated about:blank
# test document usable in browsers that disallow network navigation.
WRAP_FETCH = '''({fragments}) => {
	const dataFetch = window.fetch;
	window.tabCalls = [];
	window.fixtureFragments = fragments;
	window.delayedCalls = [];
	window.tabEvents = [];
	window.delayMode = '';
	window.releaseDelayed = null;
	window.onunhandledrejection = event => window.tabEvents.push(['unhandled', String(event.reason)]);
	for (const name of ['before-content', 'loaded', 'unload', 'error']) document.addEventListener('base3:tab-control:' + name, event => window.tabEvents.push([name,event.detail.target]));
	window.fetch = async (url, options = {}) => {
		const target = new URL(url);
		if (target.pathname.startsWith('/tabs/')) {
			const name = target.pathname.split('/').pop();
			window.tabCalls.push(name);
			const list = fragments[name];
			const html = list.shift();
			if (typeof html !== 'string') throw Error('Missing fresh tab fixture: ' + name);
			return new Response(html, {headers:{'Content-Type':'text/html'}});
		}
		if (['/credentials','/encryption'].includes(target.pathname)) {
			const req = JSON.parse(options.body);
			if (window.delayMode === req.mode) {
				window.delayMode = '';
				const entry = {mode:req.mode, aborted:false, released:false};
				window.delayedCalls.push(entry);
				const signal = options.signal;
				signal.addEventListener('abort', () => entry.aborted = true, {once:true});
				// Simulate a server operation which finishes despite browser abort.
				const response = await dataFetch(url, options);
				await new Promise(resolve => window.releaseDelayed = () => {entry.released=true; resolve();});
				return response;
			}
		}
		return dataFetch(url, options);
	};
}'''

def tab_shell(active, initial_ajax, content):
	return subprocess.check_output(['php', str(Path(__file__).with_name('KeyHarborAdministrationTabBrowserFixture.php')), active, 'ajax' if initial_ajax else 'server'], input=content, text=True)

def setup(browser, lang, width, dev, initial_ajax, reverse, initial):
	page = browser.new_page(viewport={'width':width, 'height':900})
	page.set_default_timeout(8000)
	errors = []
	page.on('pageerror', lambda error: errors.append(str(error)))
	page.set_content('<html lang="'+lang+'"><body class="embed"><main></main></body></html>')
	gridcss = (ROOT/'plugin/ClientStack/dev/ModularGrid/src/styles/modulargrid.css' if dev else GRID/'styles/modulargrid.css').read_text()
	css = [HOST.read_text(), (DROPDOWN/'styles/modulardropdown.css').read_text(), re.sub(r'@import[^;]+;', '', gridcss), (DIALOG/'styles/modulardialog.css').read_text(), (KH/'assets/keyharbor/keyharbor.css').read_text()]
	if reverse: css=css[1:]+css[:1]
	for value in css:
		page.add_style_tag(content=value)
	urls = page.evaluate('''sources => {const imports={};for(const [id,source] of Object.entries(sources)) imports[id]=URL.createObjectURL(new Blob([source],{type:'text/javascript'}));const map=document.createElement('script');map.type='importmap';map.textContent=JSON.stringify({imports});document.head.append(map);return imports;}''', module_sources(dev))
	def render(mode):
		html = fixture(lang, mode)
		html = re.sub(r'<link\b[^>]*>', '', html)
		return html.replace('https://fixture.invalid/plugin/ClientStack/assets/modulargrid/index.js', urls['@fixture/modulargrid/index.js']).replace('https://fixture.invalid/plugin/ClientStack/assets/modulardialog/index.js', urls['@fixture/modulardialog/index.js'])
	# Fresh PHP rendering per response (real instance IDs, not cloned initial markup).
	fragments = {mode:[render(mode) for _ in range(16)] for mode in ('llm', 'admin', 'service', 'personal', 'encryption')}
	fragments['other'] = ['<h3>Other settings</h3>']*16
	page.evaluate(MOCK, {'mode':'admin', 'count':250})
	page.evaluate(WRAP_FETCH, {'fragments':fragments})
	page.evaluate('''url=>{window.fixtureGridUrl=url;window.delayedGridUrl=URL.createObjectURL(new Blob(["await new Promise(resolve=>window.releaseImport=resolve); export * from '@fixture/modulargrid/index.js';"],{type:'text/javascript'}));}''',urls['@fixture/modulargrid/index.js'])
	content = '' if initial_ajax else render(initial)
	shell = tab_shell(initial, initial_ajax, content)
	# Initial server-rendered page scripts run in their original order, as when the
	# browser parses the full page. All subsequent scripts run in TabControl itself.
	page.evaluate('''html => {const t=document.createElement('template');t.innerHTML=html;const scripts=[...t.content.querySelectorAll('script')];for(const s of scripts)s.remove();document.querySelector('main').append(t.content);for(const source of scripts){const s=document.createElement('script');s.textContent=source.textContent;document.querySelector('main').append(s);}}''', shell)
	page.wait_for_function("document.querySelector('.mg-table-scroll') && document.querySelector('.mg-inline-buttons button') && !document.querySelector('.mg-inline-buttons button').disabled")
	return page, errors

def run_round(page, errors, round_no):
	seen = set()
	personal_seen = set()
	panel = page.locator('[data-base3-tab-panel]')
	root = page.locator('[data-keyharbor-admin]')
	modals = page.locator('.md-surface:visible')
	personal = page.locator('[data-keyharbor-user]')
	def click_target(name, group):
		bar = page.locator(group)
		link = bar.locator('[data-base3-tab-target="'+name+'"]')
		if not link.count(): return False
		if modals.count():
			# Real host link activation while the dialog backdrop blocks pointer input.
			link.first.evaluate('element => element.click()')
		else:
			if not link.first.is_visible():
				bar.locator('summary').click()
			link.first.click()
		return True
	def switch(name):
		if panel.get_attribute('data-base3-tab-target') == name: return
		if name in ('personal','admin','service','encryption'):
			group='[data-base3-tab-group="credentials"]:visible'
			if not page.locator(group).count():
				assert click_target('personal','.base3-tab-control-primary-bar')
				expect(panel).to_have_attribute('data-base3-tab-target','personal')
				expect(page.locator('[data-base3-tab-control]')).to_have_attribute('aria-busy','false')
			if name != 'personal' or panel.get_attribute('data-base3-tab-target') != 'personal':
				assert click_target(name,group)
		else:
			assert click_target(name,'.base3-tab-control-primary-bar')
		expect(panel).to_have_count(1)
		expect(panel).to_have_attribute('data-base3-tab-target', name)
		expect(panel).to_be_visible()
		expect(page.locator('[data-base3-tab-control]')).to_have_attribute('aria-busy','false')
	def ready_personal(count=50):
		expect(personal).to_have_count(1)
		expect(personal.locator('.mg-table tbody tr.mg-row')).to_have_count(count)
		if count: expect(personal.locator('.mg-inline-buttons button').first).to_be_enabled()
		identity = personal.get_attribute('id')
		assert identity not in personal_seen
		personal_seen.add(identity)
		assert personal.get_attribute('data-ready') == '1'
		assert all('test-service-' not in value for value in personal.locator('.mg-row').all_text_contents())
		return identity
	def ready(name):
		expect(root).to_have_count(1)
		expect(root).to_have_attribute('data-service-only', '1' if name == 'service' else '0')
		page.wait_for_function("document.querySelector('[data-keyharbor-admin] .mg-inline-buttons button') && !document.querySelector('[data-keyharbor-admin] .mg-inline-buttons button').disabled")
		expect(root.locator('table.mg-table')).to_have_count(1)
		expect(root.locator('.mg-table tbody tr.mg-row')).to_have_count(50)
		identity = root.get_attribute('id')
		assert identity not in seen, 'Expected a fresh PHP-rendered root for each AJAX load'
		seen.add(identity)
		assert root.get_attribute('data-ready') == '1'
		if name == 'service':
			values = root.locator('.mg-table tbody tr.mg-row').all_text_contents()
			assert values and all('test-service-' in value or 'fixture-late-service' in value for value in values)
		return identity
	def no_detached_dialogs():
		expect(page.locator('.md-surface:visible')).to_have_count(0)
		assert all(not value for value in page.locator('[data-service-token-value],[data-token-value]').all_text_contents())
	def open_editor():
		root.locator('.mg-inline-buttons button').first.click()
		expect(modals).to_have_count(1)
		return modals
	def release():
		page.evaluate('window.releaseDelayed()')
		page.wait_for_timeout(100)
	initial_encryption = None
	if panel.get_attribute('data-base3-tab-target') == 'encryption':
		initial_encryption=page.locator('[data-keyharbor-encryption]').get_attribute('id'); switch('llm')
	if panel.get_attribute('data-base3-tab-target') == 'personal':
		ready_personal(); switch('llm')
	# Real primary/secondary navigation from the LLM reference to all credential tabs.
	switch('admin'); admin_id = ready('admin')
	root.locator('.mg-table-scroll').evaluate('e=>e.scrollTop=e.scrollHeight')
	expect(root.locator('.mg-table tbody tr.mg-row')).to_have_count(100)
	open_editor()
	switch('service'); service_id = ready('service'); no_detached_dialogs()
	assert admin_id != service_id
	assert not page.locator('#'+admin_id).count()
	# Service-only scope must survive reinitialization and reload.
	root.locator('.mg-table-scroll').evaluate('e=>e.scrollTop=e.scrollHeight')
	expect(root.locator('.mg-table tbody tr.mg-row')).to_have_count(100)
	# Switch while a list request is in flight; a late result must not recreate the old grid.
	page.evaluate("window.delayMode='list'")
	root.locator('.mg-inline-buttons button').nth(1).click()
	page.wait_for_function("window.delayedCalls.length===1")
	switch('admin'); ready('admin')
	page.wait_for_function("window.delayedCalls[0].aborted")
	release(); expect(root.locator('table.mg-table')).to_have_count(1)
	# Switch with a pending credential creation, including a late token response.
	dialog = open_editor()
	dialog.locator('[data-service-field="subject_id"]').fill('fixture-late-service')
	dialog.locator('[data-service-field="label"]').fill('Late token')
	dialog.locator('[data-operation-grant][value="getEntries"]').check()
	page.evaluate("window.delayMode='create_service'")
	dialog.locator('[data-md-button="save"]').click()
	page.wait_for_function("window.delayedCalls.length===2")
	switch('service'); ready('service')
	page.wait_for_function("window.delayedCalls[1].aborted")
	release(); no_detached_dialogs()
	# A normally completed credential rotation opens the token dialog; leaving the
	# tab must remove it and clear the one-time token before the next instance.
	row = root.locator('.mg-row').filter(has_text='Late token')
	expect(row).to_have_count(1)
	row.locator('.mg-row-actions-trigger').click()
	# The created service is active; rotate is the second available action.
	page.locator('.mg-row-action-button:visible').nth(1).click()
	expect(modals).to_have_count(1)
	modals.locator('[data-md-button="rotate_service"]').click()
	expect(modals.locator('[data-service-token-value]')).to_have_text('fixture-rotated-token')
	switch('llm'); no_detached_dialogs()
	expect(root).to_have_count(0)
	page.wait_for_function("document.querySelector('.service-config-admin .mg-table-scroll') && !document.querySelector('.service-config-admin .mg-inline-buttons button').disabled")
	# Reenter after full unload of both admin instances and the reference.
	switch('admin'); ready('admin'); no_detached_dialogs()
	switch('service'); ready('service'); no_detached_dialogs()
	switch('other'); no_detached_dialogs(); expect(root).to_have_count(0)
	# Personal grid: three pages and unload with an in-flight append.
	switch('personal'); pid = ready_personal()
	personal.locator('.mg-table-scroll').evaluate('e=>e.scrollTop=e.scrollHeight')
	expect(personal.locator('.mg-row')).to_have_count(100)
	personal.locator('.mg-table-scroll').evaluate('e=>e.scrollTop=e.scrollHeight')
	expect(personal.locator('.mg-row')).to_have_count(125)
	personal.locator('.mg-inline-buttons button').nth(1).click()
	expect(personal.locator('.mg-row')).to_have_count(50)
	page.evaluate("window.delayMode='list'")
	personal.locator('.mg-table-scroll').evaluate('e=>e.scrollTop=e.scrollHeight')
	page.wait_for_function('window.delayedCalls.length===3')
	switch('admin'); ready('admin'); page.wait_for_function('window.delayedCalls[2].aborted'); release()
	assert not page.locator('#'+pid).count()
	switch('personal'); ready_personal()
	personal.locator('.mg-inline-buttons button').first.click()
	expect(modals).to_have_count(1)
	modals.locator('[data-field="label"]').fill('Personal delayed creation')
	modals.locator('[data-service-grant][value="example.read"]').check()
	page.evaluate("window.delayMode='create'")
	modals.locator('[data-md-button="save"]').click()
	page.wait_for_function('window.delayedCalls.length===4')
	switch('service'); ready('service'); page.wait_for_function('window.delayedCalls[3].aborted'); release(); no_detached_dialogs()
	switch('personal'); ready_personal()
	row=personal.locator('.mg-row').filter(has_text='Personal delayed creation')
	expect(row).to_have_count(1)
	row.locator('.mg-row-actions-trigger').click()
	# Leave with the real row menu open, then reopen and rotate the new credential.
	switch('llm'); no_detached_dialogs(); expect(page.locator('.mg-row-action-button:visible')).to_have_count(0)
	switch('personal'); ready_personal()
	row=personal.locator('.mg-row').filter(has_text='Personal delayed creation')
	row.locator('.mg-row-actions-trigger').click()
	page.locator('.mg-row-action-button:visible').nth(1).click()
	modals.locator('[data-md-button="rotate"]').click()
	expect(modals.locator('[data-token-value]')).to_have_text('fixture-personal-rotated')
	switch('other'); no_detached_dialogs()
	# Delay an actual module import: load a fragment, leave before the imported
	# module resolves, and release its real exports after the next tab is ready.
	page.evaluate("window.fixtureFragments.personal[0]=window.fixtureFragments.personal[0].replaceAll(window.fixtureGridUrl,window.delayedGridUrl)")
	switch('personal'); page.wait_for_function('typeof window.releaseImport === "function"')
	expect(personal.locator('.mg-table')).to_have_count(0)
	stale=personal.get_attribute('id'); switch('llm')
	page.evaluate('window.releaseImport()'); page.wait_for_timeout(100)
	assert not page.locator('#'+stale).count(); no_detached_dialogs()
	switch('personal'); ready_personal()
	page.evaluate('window.denied=true')
	personal.locator('.mg-inline-buttons button').nth(1).click()
	expect(personal.locator('.mg-inline-buttons button').first).to_be_disabled()
	expect(personal.locator('.mg-row')).to_have_count(0)
	expect(personal.locator('[data-meta]')).to_have_text('')
	switch('other'); page.evaluate('window.denied=false'); no_detached_dialogs()
	switch('personal'); ready_personal()
	personal.locator('.mg-inline-buttons button').first.click(); expect(modals).to_have_count(1)
	switch('other'); no_detached_dialogs(); expect(personal).to_have_count(0)
	encryption_seen = {initial_encryption} if initial_encryption else set()
	encryption = page.locator('[data-keyharbor-encryption]')
	def ready_encryption():
		expect(encryption).to_have_count(1)
		expect(encryption.locator('.mg-inline-buttons button').first).to_be_enabled()
		expect(encryption.locator('.mg-row')).to_have_count(50)
		identity=encryption.get_attribute('id'); assert identity not in encryption_seen
		encryption_seen.add(identity)
		return identity
	# Actual AJAX entry, append, leave with an open dialog, and re-entry.
	switch('encryption');eid=ready_encryption()
	encryption.locator('.mg-table-scroll').evaluate('e=>e.scrollTop=e.scrollHeight');expect(encryption.locator('.mg-row')).to_have_count(100)
	encryption.locator('.mg-inline-buttons button').first.click();expect(modals).to_have_count(1)
	switch('llm');no_detached_dialogs();assert not page.locator('#'+eid).count()
	switch('encryption');ready_encryption();page.evaluate("window.delayMode='list'")
	encryption.locator('.mg-table-scroll').evaluate('e=>e.scrollTop=e.scrollHeight');page.wait_for_function('window.delayedCalls.length===5')
	switch('admin');ready('admin');page.wait_for_function('window.delayedCalls[4].aborted');release();no_detached_dialogs()
	switch('encryption');ready_encryption();encryption.locator('.mg-inline-buttons button').first.click()
	modals.locator('[data-field="id"]').fill('delayed-profile');modals.locator('[data-field="label"]').fill('Delayed profile');modals.locator('[data-field="method"]').select_option('xchacha20poly1305-v1')
	page.evaluate("window.delayMode='save'");modals.locator('[data-md-button="save"]').click();page.wait_for_function('window.delayedCalls.length===6')
	switch('service');ready('service');page.wait_for_function('window.delayedCalls[5].aborted');release();no_detached_dialogs()
	switch('encryption');ready_encryption();expect(encryption.locator('.mg-row').first).to_contain_text('Delayed profile')
	encryption.locator('.mg-row').first.locator('.mg-row-actions-trigger').click();switch('llm');expect(page.locator('.mg-row-action-button:visible')).to_have_count(0)
	switch('encryption');ready_encryption();page.evaluate('window.denied=true');encryption.locator('.mg-inline-buttons button').nth(1).click();expect(encryption.locator('.mg-row')).to_have_count(0);expect(encryption.locator('.mg-inline-buttons button').first).to_be_disabled()
	switch('other');page.evaluate('window.denied=false');no_detached_dialogs()
	# Fresh module loading race in the new tab. Each delayed module URL is unique.
	page.evaluate("""()=>{const url=URL.createObjectURL(new Blob(["await new Promise(resolve=>window.releaseEncryptionImport=resolve); export * from '@fixture/modulargrid/index.js';"],{type:'text/javascript'}));window.fixtureFragments.encryption[0]=window.fixtureFragments.encryption[0].replaceAll(window.fixtureGridUrl,url);}""")
	switch('encryption');page.wait_for_function('typeof window.releaseEncryptionImport === "function"');eid=encryption.get_attribute('id');expect(encryption.locator('.mg-table')).to_have_count(0);switch('llm');page.evaluate('window.releaseEncryptionImport()');page.wait_for_timeout(100);assert not page.locator('#'+eid).count();no_detached_dialogs()
	switch('encryption');ready_encryption();encryption.locator('.mg-inline-buttons button').first.click();expect(modals).to_have_count(1);switch('other');no_detached_dialogs()
	# No old detached dialogs, no leaked token, no duplicate grid.
	expect(page.locator('.md-root')).to_have_count(0)
	assert not page.locator('.mg-table').count()
	events = page.evaluate('window.tabEvents')
	assert not [event for event in events if event[0] in ('error','unhandled')], events
	assert not errors, errors
	assert len(seen) == 10, seen
	assert len(personal_seen) in (6,7), personal_seen
	return {'round':round_no, 'fresh_admin_instances':len(seen),'fresh_personal_instances':len(personal_seen),'fresh_encryption_instances':len(encryption_seen),'cancelled_imports':1, 'ajax_tabs':page.evaluate('window.tabCalls'), 'delayed_requests':page.evaluate('window.delayedCalls'), 'tab_events':events, 'javascript_errors':errors}

if __name__ == '__main__':
	results = []
	with sync_playwright() as playwright:
		browser = playwright.chromium.launch(executable_path=os.environ.get('CHROMIUM_EXECUTABLE','/usr/bin/chromium'), args=['--no-sandbox'], headless=True)
		for number in range(1,11):
			if len(sys.argv) > 1 and number != int(sys.argv[1]):
				continue
			lang = 'de' if number % 2 else 'en'
			width = [1280,1280,1024,1024,900,768,640,390,1280,390][number-1]
			dev = number % 2 == 0
			initial_ajax = number % 3 != 0
			initial = 'encryption' if number % 3 == 0 else 'llm'
			page, errors = setup(browser, lang, width, dev, initial_ajax, number % 2 == 0, initial)
			try:
				result = run_round(page, errors, number)
				results.append({**result, 'language':lang,'width':width,'grid_source':'dev' if dev else 'assets','initial_load':'ajax' if initial_ajax else 'server','initial_tab':initial})
				print('PASS', number, lang, width, 'ajax' if initial_ajax else 'server', flush=True)
			except Exception:
				page.screenshot(path=str(OUTPUT/f'ajax-failed-{number}.png'))
				print('FAIL', number, errors, page.evaluate('window.tabEvents'), flush=True)
				raise
			finally:
				page.close()
		browser.close()
	(OUTPUT/('ajax-results-'+str(sys.argv[1])+'.json' if len(sys.argv)>1 else 'ajax-results.json')).write_text(json.dumps(results, indent=2, ensure_ascii=False))
