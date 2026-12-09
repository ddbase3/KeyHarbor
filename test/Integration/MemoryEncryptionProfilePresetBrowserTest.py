# Exercise the real existing MissionBay preset editor, not a custom select or modal.
from pathlib import Path
import json, os, re, subprocess, sys
from playwright.sync_api import sync_playwright, expect

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'Display'))
from KeyHarborAdministrationGridBrowserTest import module_sources, GRID, DIALOG, DROPDOWN, HOST, OUTPUT

schema = json.loads(subprocess.check_output(['php', str(HERE / 'MemoryEncryptionProfileMigrationSmoke.php'), '--schema'], text=True))
results = []
with sync_playwright() as playwright:
	browser = playwright.chromium.launch(executable_path=os.environ.get('CHROMIUM_EXECUTABLE','/usr/bin/chromium'), args=['--no-sandbox'], headless=True)
	for lang, width, stored in [('de',1280,'profile-a'),('en',900,''),('de',390,'missing-profile'),('en',1280,{'mode':'fixed','value':'profile-b'})]:
		page = browser.new_page(viewport={'width':width,'height':900})
		errors = []
		page.on('pageerror',lambda error: errors.append(str(error)))
		html = subprocess.check_output(['php',str(HERE / 'MemoryEncryptionProfilePresetBrowserFixture.php'),lang], input=json.dumps(schema),text=True)
		scripts = re.findall(r'<script(?:\s[^>]*)?>(.*?)</script>',html,re.S)
		html = re.sub(r'<script(?:\s[^>]*)?>.*?</script>','',html,flags=re.S)
		html = re.sub(r'<link\b[^>]*>','',html)
		page.set_content('<html><body class="embed">'+html+'</body></html>')
		for css in [HOST,DROPDOWN/'styles/modulardropdown.css',GRID/'styles/modulargrid.css',DIALOG/'styles/modulardialog.css']:
			page.add_style_tag(content=re.sub(r'@import[^;]+;','',css.read_text()))
		urls=page.evaluate('''sources=>{const imports={};for(const [id,source] of Object.entries(sources))imports[id]=URL.createObjectURL(new Blob([source],{type:'text/javascript'}));const map=document.createElement('script');map.type='importmap';map.textContent=JSON.stringify({imports});document.head.append(map);return imports;}''',module_sources())
		page.evaluate('''stored=>{window.calls=[];window.record={id:'memory-main',preset_id:'memory-main',label:'Memory',type:'databasememoryagentresource',enabled:true,config:{encryptionprofile:stored,max:20},docks:{}};window.fetch=async(url,options)=>{const req=JSON.parse(options.body);window.calls.push(req);const response=req.mode==='page'?{ok:true,data:[],total:0}:req.mode==='record'?{ok:true,record:window.record}:req.mode==='save'?{ok:true,record:{...window.record,config:JSON.parse(req.config_json)}}:{ok:false,error:'Unexpected fixture request'};return new Response(JSON.stringify(response),{status:200,headers:{'Content-Type':'application/json'}});};}''',stored)
		page.add_script_tag(content=scripts[-1].replace('https://fixture.invalid/plugin/ClientStack/assets/modulargrid/index.js',urls['@fixture/modulargrid/index.js']).replace('https://fixture.invalid/plugin/ClientStack/assets/modulardialog/index.js',urls['@fixture/modulardialog/index.js']))
		modal=page.locator('.md-surface:visible')
		expect(modal).to_have_count(1,timeout=10000)
		select=modal.locator('select[data-config-key="encryptionprofile"]')
		current=stored['value'] if isinstance(stored,dict) else stored
		expect(select).to_have_value(current)
		choices=select.locator('option').evaluate_all('nodes=>nodes.map(n=>n.value)')
		assert choices==['','profile-a','profile-b']+(['missing-profile'] if current=='missing-profile' else []),choices
		if current=='profile-a': page.screenshot(path=str(OUTPUT/'screens'/'preset-encryption-selection.png'))
		select.select_option('')
		expect(select).to_have_value('')
		# Selecting an empty value must serialize the explicit choice, not the first profile.
		chosen='' if lang=='en' else 'profile-b'
		select.select_option(chosen)
		modal.locator('[data-md-button="save"]').click()
		page.wait_for_function("window.calls.some(c=>c.mode==='save')")
		payload=page.evaluate("window.calls.find(c=>c.mode==='save')")
		expected={'mode':'fixed','value':chosen} if isinstance(stored,dict) else chosen
		assert json.loads(payload['config_json'])['encryptionprofile']==expected,payload
		expect(modal).to_have_count(0)
		# Existing retrieval-tool enum still renders in the same generic editor.
		page.locator('.agent-component-preset-step5-top-actions button').first.click()
		expect(modal).to_have_count(1)
		modal.locator('select[name="type"]').select_option('retrievalagenttool')
		collection=modal.locator('select[data-config-key="collectionkey"]')
		expect(collection).to_have_count(1)
		assert collection.locator('option').evaluate_all('nodes=>nodes.map(n=>n.value)')==['','docs','knowledge']
		collection.select_option('knowledge')
		expect(collection).to_have_value('knowledge')
		assert not errors,errors
		results.append({'language':lang,'width':width,'stored':stored,'choices':choices,'saved':expected,'retrieval_enum':True,'errors':errors})
		print('PASS',lang,width,stored,flush=True)
		page.close()
	browser.close()
(OUTPUT/'preset-editor-results.json').write_text(json.dumps(results,indent=2,ensure_ascii=False))
