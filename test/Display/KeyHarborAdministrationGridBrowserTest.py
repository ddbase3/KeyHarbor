from pathlib import Path
import json, re, subprocess, os, sys, posixpath
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[4]
# Browser fixture uses the real templates and components; only AJAX/clipboard are simulated.
# No test-only code is loaded by the application.
ASSETS=ROOT/'plugin/ClientStack/assets'
GRID=ASSETS/'modulargrid'
DIALOG=ASSETS/'modulardialog'
DROPDOWN=ASSETS/'modulardropdown'
KH=ROOT/'plugin/KeyHarbor'
HOST=ROOT/'plugin/Base3Template/assets/custom/style.css'
OUTPUT=Path(os.environ.get('KEYHARBOR_BROWSER_OUTPUT', '/tmp/keyharbor-browser-tests'))
SCREEN=OUTPUT/'screens'; SCREEN.mkdir(parents=True,exist_ok=True)

def fixture(lang,mode):
	return subprocess.check_output(['php', str(Path(__file__).with_name('KeyHarborAdministrationGridBrowserFixture.php')), lang, mode],text=True)

def module_sources(dev=False):
	paths={}
	for folder,name in [(ROOT/'plugin/ClientStack/dev/ModularGrid/src' if dev else GRID,'modulargrid'),(DIALOG,'modulardialog'),(DROPDOWN,'modulardropdown')]:
		for p in folder.rglob('*.js'):
			key=name+'/'+p.relative_to(folder).as_posix()
			def replace(m):
				return m[1]+m[2]+'@fixture/'+posixpath.normpath(posixpath.join(posixpath.dirname(key),m[3]))+m[2]
			paths['@fixture/'+key]=re.sub(r'(\bfrom\s+|\bimport\s*)([\'"])(\.[^\'"\n]+)\2', replace, p.read_text())
	return paths

MOCK='''({mode,count}) => {
	window.fixtureCalls = [];
	window.denied = false;
	window.denialStatus = 403;
	window.failMutation = false;
	window.noServices = false;
	window.fixtureCopied = ''; Object.defineProperty(window,'isSecureContext',{configurable:true,value:true}); Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{window.fixtureCopied=text;}}});
	const services = [{service_id:'example.read',label:'Example service',operations:['getEntries','getDetails'],description:'Read fixture records',http_endpoints:[{method:'POST',path:'/example/read',example_json_body:{query:'test'}}]}];
	const profile={id:'42',login:'demo',name:'Demo User',email:'demo@example.invalid',language:'en',admin:false};
	const rows = Array.from({length:count},(_,i)=>({id:'id'+i,public_id:'pub'+i,token_prefix:'b3k_pub'+i+'_',auth_mode:i%2===0?'hmac':'bearer',label:'Credential '+String(i).padStart(3,'0'),subject_type:mode==='personal'?'user':i%2===0?'service':'user',subject_id:mode==='personal'?'42':i%2===0?'test-service-'+i:'42',owner_user_id:'42',owner_login:'demo',owner_name:'Demo User',notification_address:'demo@example.invalid',notification_language:'en',status:['active','expired','revoked'][i%3],created_at:1000+i,expires_at:i%3===1?1000000000:null,service_ids:mode==='personal'&&i===0?['example.read','unavailable.old']:['example.read'],operation_grants:{'example.read':['getEntries']},resource_constraints:{'example.read':{'getEntries':{version:1,expression:{kind:'compare',attribute:'id',operator:'eq',value:42}}}}}));
	if(mode==='personal') rows.push({...rows[0],id:'foreign-id',label:'Foreign owner',owner_user_id:'99',subject_id:'99',subject_type:'user'},{...rows[0],id:'technical-id',label:'Technical service',owner_user_id:'42',subject_id:'test-service-forbidden',subject_type:'service'});
	const drivers=[{driver:'fixture',label:'Fixture driver'}], connections=[{id:'fixture',name:'Fixture connection',type:'openai',enabled:true}];
	const llms=Array.from({length:count},(_,i)=>({id:'llm'+i,name:'LLM '+String(i).padStart(3,'0'),connection:'fixture',connectionName:'Fixture connection',connectionType:'openai',connectionEnabled:true,driver:'fixture',driverLabel:'Fixture driver',model:'test-model',temperature:0.3,maxTokens:4000,enabled:true,options:{}}));
	const methods=['aes-256-cbc-legacy-v1','xchacha20poly1305-v1'];
	const profiles=Array.from({length:count},(_,i)=>({id:'profile-'+String(i).padStart(3,'0'),label:'Profile '+String(i).padStart(3,'0'),method:methods[i%2],key_id:'key-'+i,key_count:1,keys:[{id:'key-'+i,mode:i%2?'env':'fixed',...(i%2?{name:'SECRET_VAR'}:{})}]}));
	const clone=x=>JSON.parse(JSON.stringify(x));
	const respond=(x,status=200)=>new Response(JSON.stringify(x),{status,headers:{'Content-Type':'application/json'}});
	window.fetch = async (url,options={})=>{
		const u=new URL(url); const req=options.method==='POST'&&options.body?.startsWith('{')?JSON.parse(options.body):Object.fromEntries(u.searchParams);
		window.fixtureCalls.push(clone(req));
		if (options.signal?.aborted) throw new DOMException('Aborted','AbortError');
		if(u.pathname==='/llms'){
			const filtered=llms.filter(r=>!req.search||r.name.toLowerCase().includes(req.search.toLowerCase()));
			const size=Number(req.pageSize)||50, offset=((Number(req.page)||1)-1)*size;
			return respond({status:'ok',data:{llms:filtered.slice(offset,offset+size),drivers,connections,total:filtered.length,group:'llm',connectionGroup:'connection'},timestamp:'2026-12-09T00:00:00Z'});
		}
		if(u.pathname==='/encryption'){
			if(window.denied)return respond({ok:false,error_code:'access_denied'},window.denialStatus);
			if(req.mode==='list'){
				const filtered=profiles.filter(r=>(!req.method||r.method===req.method)&&(!req.search||[r.id,r.label,r.method,r.key_id,r.key_count].join(' ').toLowerCase().includes(req.search.toLowerCase())));
				filtered.sort((a,b)=>{const c=typeof a[req.sort]==='number'?a[req.sort]-b[req.sort]:String(a[req.sort]).localeCompare(String(b[req.sort]));return req.direction==='desc'?-c:c;});
				return respond({ok:true,methods,profiles:filtered.slice((req.page-1)*req.pageSize,req.page*req.pageSize),total:filtered.length});
			}
			if(window.failMutation)return respond({ok:false,error_code:'validation',validation_reason:'profile_fields'});
			if(req.mode==='save'){
				const record=clone(req.profile);let previous=profiles.find(r=>r.id===record.id);
				if(!record.keys.length)record.keys=[{id:'generated-'+record.id,mode:'fixed'}];
				for(const key of record.keys)if(!key.id)key.id='generated-'+record.id;
				record.key_id=record.key_id||record.keys[0].id;record.key_count=record.keys.length;
				if(previous)Object.assign(previous,record);else profiles.push(record);
				return respond({ok:true});
			}
			if(req.mode==='rotate'){
				const record=profiles.find(r=>r.id===req.profile_id);record.key_id='rotated-'+record.id;record.keys.push({id:record.key_id,mode:'fixed'});record.key_count=record.keys.length;
				return respond({ok:true,key_id:record.key_id});
			}
			throw Error('Unexpected profile operation');
		}
		if(u.pathname!=='/credentials') throw Error('Unexpected fixture fetch '+url);
		const personal=u.searchParams.get('personal')==='1';
		if(window.denied) return respond({ok:false,error_code:'access_denied'},window.denialStatus);
		if(req.mode==='list'){
			const filtered=rows.filter(r=>(!personal||(r.subject_type==='user'&&r.owner_user_id===profile.id))&&(u.searchParams.get('service')!=='1'||r.subject_type==='service')&&(!req.status||r.status===req.status)&&(!req.search||[r.label,r.public_id,r.owner_name,r.owner_login,r.owner_user_id,r.notification_address,r.subject_type,r.subject_id,...r.service_ids].join(' ').toLowerCase().includes(req.search.toLowerCase())));
			filtered.sort((a,b)=>{let av=a[req.sort],bv=b[req.sort];const c=typeof av==='number'&&typeof bv==='number'?av-bv:String(av).localeCompare(String(bv));return req.direction==='desc'?-c:c;});
			const size=req.pageSize, offset=(req.page-1)*size;
			return respond({ok:true,credentials:filtered.slice(offset,offset+size),services:window.noServices?[]:services,total:filtered.length,profile});
		}
		if(window.failMutation) return respond({ok:false,error_code:'invalid_input'});
		if(req.mode==='create'&&personal){
			const row={id:'personal-new',public_id:'personal-pub',token_prefix:'b3k_personal-pub_',status:'active',subject_type:'user',subject_id:'42',owner_user_id:'42',owner_login:'demo',owner_name:'Demo User',created_at:999999,...req,auth_mode:req.authentication_mode};delete row.mode;
			rows.unshift(row);return respond({ok:true,action:'created',credential:row,token:'fixture-personal-token'});
		}
		if(req.mode==='create_service'){
			const row={...rows[0],owner_user_id:'42',owner_login:'demo',owner_name:'Demo User',id:'new-id',public_id:'new-pub',status:'active',subject_type:'service',created_at:999999,service_ids:Object.keys(req.operation_grants),...req}; delete row.mode;
			rows.unshift(row);return respond({ok:true,action:'created',credential:row,token:'fixture-created-token'});
		}
		const row=rows.find(r=>r.id===req.credential_id);
		if(!row||(personal&&(row.subject_type!=='user'||row.owner_user_id!==profile.id)))return respond({ok:false,error_code:'not_found'});
		if(req.mode==='update'&&personal){Object.assign(row,{label:req.label,notification_address:req.notification_address,notification_language:req.notification_language,expires_at:req.expires_at,service_ids:req.service_ids});return respond({ok:true,action:'updated',credential:row});}
		if(req.mode==='rotate'&&personal)return respond({ok:true,action:'rotated',credential:row,token:'fixture-personal-rotated'});
		if(req.mode==='update_service') {Object.assign(row,{label:req.label,notification_address:req.notification_address,notification_language:req.notification_language,expires_at:req.expires_at,operation_grants:req.operation_grants,service_ids:Object.keys(req.operation_grants),resource_constraints:req.resource_constraints});return respond({ok:true,action:'updated',credential:row});}
		if(req.mode==='rotate_service')return respond({ok:true,action:'rotated',credential:row,token:'fixture-rotated-token'});
		if(req.mode==='revoke'){row.status='revoked';return respond({ok:true,action:'revoked',credential:row});}
		if(req.mode==='delete'){rows.splice(rows.indexOf(row),1);return respond({ok:true,action:'deleted',credential_id:req.credential_id});}
		throw Error('Unexpected action');
	};
}'''

def setup(browser,lang,mode,width,height,dev,reverse,count):
	page=browser.new_page(viewport={'width':width,'height':height})
	page.set_default_timeout(4000)
	errors=[]
	page.on('pageerror',lambda e:errors.append(str(e)))
	html=fixture(lang,mode)
	scripts=re.findall(r'<script(?:\s[^>]*)?>(.*?)</script>',html,re.S)
	html=re.sub(r'<script(?:\s[^>]*)?>.*?</script>','',html,flags=re.S)
	html=re.sub(r'<link\b[^>]*>','',html)
	page.set_content('<html lang="'+lang+'"><body class="embed"><main style="padding:12px"><section class="base3-tab-control-panel">'+html+'</section></main></body></html>')
	gridcss=(ROOT/'plugin/ClientStack/dev/ModularGrid/src/styles/modulargrid.css' if dev else GRID/'styles/modulargrid.css').read_text()
	gridcss=re.sub(r'@import[^;]+;','',gridcss)
	css=[HOST.read_text(),(DROPDOWN/'styles/modulardropdown.css').read_text(),gridcss,(DIALOG/'styles/modulardialog.css').read_text(),(KH/'assets/keyharbor/keyharbor.css').read_text()]
	if reverse: css=css[1:]+css[:1]
	for c in css: page.add_style_tag(content=c)
	urls=page.evaluate('''sources=>{const imports={}; for(const [id,source] of Object.entries(sources))imports[id]=URL.createObjectURL(new Blob([source],{type:'text/javascript'})); const map=document.createElement('script');map.type='importmap';map.textContent=JSON.stringify({imports});document.head.append(map);return imports;}''',module_sources(dev))
	page.evaluate(MOCK,{'mode':mode,'count':count})
	if mode=='llm':
		script=scripts[-1].replace('https://fixture.invalid/plugin/ClientStack/assets/modulargrid/index.js',urls['@fixture/modulargrid/index.js']).replace('https://fixture.invalid/plugin/ClientStack/assets/modulardialog/index.js',urls['@fixture/modulardialog/index.js'])
	else:
		page.locator('[data-keyharbor-admin],[data-keyharbor-user],[data-keyharbor-encryption]').evaluate('(e,u)=>{e.dataset.gridUrl=u.grid;e.dataset.dialogUrl=u.dialog;}',{'grid':urls['@fixture/modulargrid/index.js'],'dialog':urls['@fixture/modulardialog/index.js']})
		script=scripts[-1]
	page.add_script_tag(content=script)
	page.wait_for_function("document.querySelector('.mg-table-scroll') && document.querySelector('[data-grid] .mg-inline-buttons button') && !document.querySelector('[data-grid] .mg-inline-buttons button').disabled",timeout=8000)
	page.wait_for_timeout(120)
	if errors: raise AssertionError(errors)
	return page,errors

METRICS='''() => {const root=document.querySelector('[data-keyharbor-admin],[data-keyharbor-user],[data-keyharbor-encryption]')||document.querySelector('.service-config-admin'); const q=s=>root.querySelector(s); const rect=e=>{const b=e.getBoundingClientRect();return {x:b.x,y:b.y,w:b.width,h:b.height,bottom:b.bottom,right:b.right};};const info=e=>{const s=getComputedStyle(e);return {rect:rect(e),font:s.fontSize,weight:s.fontWeight,color:s.color,background:s.backgroundColor,border:s.borderTopWidth,borderColor:s.borderTopColor,radius:s.borderRadius,padding:s.padding,display:s.display,flex:s.flexDirection,gap:s.gap,margin:s.margin};};const toolbar=q('[data-zone="toolbar"]'), filters=q('[data-zone="filters"]'), view=q('.mg-admin-table-view'), scroll=q('.mg-table-scroll');const add=toolbar.querySelector('button');const reload=toolbar.querySelectorAll('button')[1];const search=toolbar.querySelector('input[type="search"]');const reset=toolbar.querySelectorAll('button')[toolbar.querySelectorAll('button').length-1];const select=filters.querySelector('select[name="status"],select[name="method"]');return {headingCount:root.querySelectorAll(':scope > h1,:scope > h2,:scope > h3,:scope > h4').length,heading:info(q('h3')),toolbar:info(toolbar),filters:info(filters),view:info(view),scroll:info(scroll),add:info(add),reload:info(reload),search:info(search),reset:info(reset),select:info(select),filterClear:info(filters.querySelector('.mg-filter-clear')),footer:info(q('[data-zone="footerInfo"]')),header:info(q('.mg-table th')),zoneKeys:[...root.querySelectorAll('.mg-zone')].map(e=>e.dataset.zone),buttons:[...toolbar.querySelectorAll('button')].map(e=>e.textContent.trim()),outsideButtons:[...root.querySelectorAll('button')].filter(e=>!e.closest('[data-grid]')).length,legacy:root.querySelectorAll('[data-summary],.keyharbor-hero,.keyharbor-admin-filters,.keyharbor-table').length,tableCount:root.querySelectorAll('table.mg-table').length,filterGroup:info(select.closest('.mg-filter-group')),icons:[...toolbar.querySelectorAll('svg')].length,rows:q('.mg-table tbody')?.querySelectorAll('tr.mg-row').length};}'''

def metrics(page):return page.evaluate(METRICS)

def check_layout(ref,got,width):
	assert got['headingCount']==1 and got['legacy']==0 and got['outsideButtons']==0 and got['tableCount']==1,got
	assert got['zoneKeys']==ref['zoneKeys']==['toolbar','filters','footerInfo'],got['zoneKeys']
	for key in ['heading','add','reload','search','reset','select','filterClear','header']:
		for style in ['font','weight','color','background','border','borderColor','radius','padding']:
			assert got[key][style]==ref[key][style],(key,style,got[key][style],ref[key][style])
	for key in ['toolbar','filters']:
		assert got[key]['border']=='0px' and got[key]['padding']=='0px' and got[key]['display']=='flex' and got[key]['flex']=='row' and got[key]['gap']=='8px',(key,got[key])
		assert abs(got[key]['rect']['w']-got['view']['rect']['w'])<1,got[key]
	assert got['view']['border']=='0px' and got['view']['padding']=='0px',got['view']
	assert got['scroll']['rect']['h']==(540 if width>900 else 420),got['scroll']
	assert abs(got['filters']['rect']['y']-got['toolbar']['rect']['bottom']-10)<1,got
	assert abs(got['view']['rect']['y']-got['filters']['rect']['bottom']-10)<1,got
	assert got['select']['rect']['w']<min(260,got['filters']['rect']['w']*.8),got['select']
	assert got['add']['background']=='rgb(47, 93, 145)' and got['icons']>=4,got
	assert len(got['buttons'])==len(ref['buttons']),got['buttons']
	assert got['add']['rect']['x']<=got['reload']['rect']['x'] or got['add']['rect']['y']<got['reload']['rect']['y'],got
	assert got['search']['rect']['y']>=got['reload']['rect']['y']-1,got



def inspect_dialog(page, mode, number):
	from playwright.sync_api import expect
	add=page.locator('.mg-inline-buttons button').first
	add.focus(); page.keyboard.press('Enter')
	modal=page.locator('.md-surface:visible')
	expect(modal).to_have_count(1)
	values=modal.evaluate('''e=>{const style=(selector)=>{const n=e.querySelector(selector);const c=getComputedStyle(n),r=n.getBoundingClientRect();return {font:c.fontSize,line:c.lineHeight,color:c.color,border:c.borderTop,weight:c.fontWeight,padding:c.padding,radius:c.borderRadius,gap:c.gap,w:r.width,h:r.height};};return {fieldset:style('fieldset'),label:style('fieldset label span'),input:style('fieldset label input'),primary:style('[data-md-button="save"]')};}''')
	if number in (1,8):page.screenshot(path=str(SCREEN/f'{number:02}-{mode}-standard-editor.png'))
	page.keyboard.press('Escape'); expect(modal).to_have_count(0)
	return values


def check_dialog_layout(reference, current):
	for part in reference:
		for key in ('font','line','color','border','weight','padding','radius','gap'):
			assert current[part][key]==reference[part][key], (part,key,current[part][key],reference[part][key])
		if part!='primary': assert abs(current[part]['w']-reference[part]['w'])<1,(part,current[part],reference[part])
		if part in ('label','input','primary'): assert abs(current[part]['h']-reference[part]['h'])<1,(part,current[part],reference[part])


def inspect_columns(page, count):
	from playwright.sync_api import expect
	root=page.locator('[data-keyharbor-user]')
	header=root.locator('th[data-mg-column-key=label]')
	scroll=root.locator('.mg-table-scroll')
	menu=root.locator('th[data-mg-column-key=label] .mg-header-menu-trigger')
	assert menu.inner_text().strip()=='\u22ef'
	# Per-column menu only exposes the displayed label and token ID.
	menu.click()
	items=page.locator('[data-mg-header-menu-action]:visible')
	keys=items.evaluate_all('nodes=>nodes.map(n=>n.dataset.mgHeaderMenuAction)')
	assert {key for key in keys if key.startswith('sort-')}=={'sort-label-asc','sort-label-desc','sort-public_id-asc','sort-public_id-desc'},keys
	items.filter(has=page.locator('svg')).count()
	page.locator('[data-mg-header-menu-action="pin-left"]:visible').click()
	expect(header).to_have_class(re.compile(r'mg-cell-pinned-left'))
	if count>100:
		scroll.evaluate('e=>e.scrollTop=80')
		expect(scroll).to_have_class(re.compile(r'mg-table-scrolled'))
		assert header.evaluate('e=>getComputedStyle(e).boxShadow')!='none'
		scroll.evaluate('e=>e.scrollTop=0')
		expect(scroll).not_to_have_class(re.compile(r'mg-table-scrolled'))
	menu.click(); page.locator('[data-mg-header-menu-action="unpin-left"]:visible').click()
	expect(header).not_to_have_class(re.compile(r'mg-cell-pinned-left'))
	menu.click(); page.locator('[data-mg-header-menu-action="move-column-after"]:visible').click()
	assert root.locator('th[data-mg-column-key]').first.get_attribute('data-mg-column-key')=='service_ids'
	header.focus(); page.keyboard.press('ArrowLeft')
	assert root.locator('th[data-mg-column-key]').first.get_attribute('data-mg-column-key')=='label'
	# Exercise the existing mouse resize control, then reset the column definitions.
	width=header.bounding_box()['width']
	handle=header.locator('.mg-column-resize-handle'); handle.scroll_into_view_if_needed()
	box=handle.bounding_box(); page.mouse.move(box['x']+box['width']/2,box['y']+box['height']/2);page.mouse.down();page.mouse.move(box['x']+box['width']/2+30,box['y']+box['height']/2,steps=4);page.mouse.up()
	assert header.bounding_box()['width']>width
	root.locator('[data-zone="toolbar"] button').last.click()
	expect(header).to_be_visible()

def wait_count(page,count):
	page.wait_for_function('(count)=>document.querySelectorAll(".mg-table tbody tr.mg-row").length===count',arg=count)

def last_call(page,criteria):
	page.wait_for_function('criteria=>{const call=window.fixtureCalls.at(-1);return call&&Object.entries(criteria).every(([key,value])=>call[key]===value);}',arg=criteria)

def get_calls(page): return page.evaluate('window.fixtureCalls')

def exercise(page,errors,mode,count,round_no,width):
	from playwright.sync_api import expect
	root=page.locator('[data-keyharbor-admin]')
	translations=json.loads(root.get_attribute('data-strings'))
	row=page.locator('.mg-table tbody tr.mg-row')
	toolbar=page.locator('[data-zone="toolbar"]')
	add=toolbar.locator('button').first
	reload=toolbar.locator('button').nth(1)
	reset=toolbar.locator('button').last
	search=toolbar.locator('input[type=search]')
	status=page.locator('select[name=status]')
	scroll=page.locator('.mg-table-scroll')
	visible_dialog=page.locator('.md-surface:visible')
	field=lambda key: visible_dialog.locator('[data-service-field="'+key+'"]')
	button=lambda key: visible_dialog.locator('[data-md-button="'+key+'"]')
	def action(key,label):
		row.filter(has_text=label).locator('.mg-row-actions-trigger').click()
		page.locator('.mg-row-action-button:visible').filter(has_text=translations[key]).click()
	def assert_modal(): expect(visible_dialog).to_have_count(1)
	def close(key='cancel'): button(key).click(); expect(visible_dialog).to_have_count(0)
	def search_for(text,n):
		search.fill(text); last_call(page,{'mode':'list','search':text,'page':1}); wait_count(page,n)
	actual=(count+1)//2 if mode=='service' else count
	last_call(page,{'mode':'list','page':1,'pageSize':50,'sort':'created_at','direction':'desc'})
	wait_count(page,min(50,actual))
	assert page.locator('.mg-paging').count()==0
	if count>=100:
		scroll.evaluate('e=>e.scrollTop=e.scrollHeight'); last_call(page,{'mode':'list','page':2,'pageSize':50}); wait_count(page,min(100,actual)); scroll.evaluate('e=>e.scrollTop=0')
		reload.click(); last_call(page,{'mode':'list','page':1}); wait_count(page,50)
		status.select_option('active'); last_call(page,{'status':'active','page':1}); wait_count(page,sum(1 for i in range(count) if i%3==0 and (mode!='service' or i%2==0)))
		search_for('Credential 000',1)
		reset.click(); last_call(page,{'mode':'list','search':'','status':'','page':1}); wait_count(page,50)
		page.locator('.mg-table th[data-mg-column-key=label]').locator('.mg-header-menu-trigger').click()
		page.locator('[data-mg-header-menu-action="sort-label-asc"]:visible').click(); last_call(page,{'sort':'label','direction':'asc','page':1}); wait_count(page,50)
		expect(row.first).to_contain_text('Credential 000')
		page.locator('thead .mg-row-actions-trigger').click()
		checkboxes=page.locator('.mg-row-actions-header-section:visible input[type=checkbox]')
		assert checkboxes.count()>=4
		checkboxes.first.uncheck(); expect(page.locator('.mg-table th[data-mg-column-key=label]')).to_have_count(0)
		reset.click(); expect(page.locator('.mg-table th[data-mg-column-key=label]')).to_have_count(1)
		if mode=='admin':
			search_for('Credential 003',1)
			row.first.locator('.mg-row-actions-trigger').click()
			expect(page.locator('.mg-row-action-button:visible')).to_have_count(1)
			expect(page.locator('.mg-row-action-button:visible')).to_have_text(translations['revoke'])
			row.first.locator('.mg-row-actions-trigger').click()
		search_for('Credential 000',1)
		row.first.locator('.mg-row-actions-trigger').click()
		expect(page.locator('.mg-row-action-button:visible')).to_have_count(3)
		row.first.locator('.mg-row-actions-trigger').click()
		reset.click(); last_call(page,{'search':'','status':'','page':1}); wait_count(page,50)
	add.click(); assert_modal()
	expect(field('label')).to_be_focused()
	assert field('expires_at').is_disabled()
	assert visible_dialog.locator('fieldset').first.evaluate('e=>{const a=e.querySelectorAll("label");return Math.abs(a[0].getBoundingClientRect().x-a[1].getBoundingClientRect().x)<1}')==(width<=620)
	assert visible_dialog.locator('fieldset').count()==4
	before=len(get_calls(page)); button('save').click(); expect(visible_dialog.locator('.md-status-error')).to_contain_text(translations['service_required_fields']); assert len(get_calls(page))==before
	field('subject_id').fill('fixture-service'); field('label').fill('Fixture new'); button('save').click(); expect(visible_dialog.locator('.md-status-error')).to_contain_text(translations['service_select_operations'])
	visible_dialog.locator('[data-operation-grant][value="getEntries"]').check()
	field('expires_enabled').check(); button('save').click(); expect(visible_dialog.locator('.md-status-error')).to_contain_text(translations['service_invalid_expiration'])
	field('notification_address').fill('fixture@example.invalid'); field('notification_language').fill('de'); field('expires_at').fill('2035-01-01T12:00')
	field('resource_constraints').fill('[]'); button('save').click(); expect(visible_dialog.locator('.md-status-error')).to_contain_text(translations['resource_constraints_invalid']); assert len(get_calls(page))==before
	constraints={'example.read':{'getEntries':{'version':1,'expression':{'kind':'compare','attribute':'id','operator':'eq','value':42}}}}
	field('resource_constraints').fill(json.dumps(constraints)); visible_dialog.locator('[data-operation-grant][value="getDetails"]').check()
	if round_no in (1,8): page.screenshot(path=str(SCREEN/(str(round_no)+'-'+mode+'-editor.png')))
	page.evaluate('window.failMutation=true'); button('save').click(); expect(visible_dialog.locator('.md-status-error')).to_contain_text(translations['error_invalid_input']); assert field('label').input_value()=='Fixture new'
	page.evaluate('window.failMutation=false'); button('save').click(); expect(visible_dialog.locator('[data-service-token-value]')).to_have_text('fixture-created-token')
	created=[call for call in get_calls(page) if call['mode']=='create_service'][-1]; assert created['resource_constraints']==constraints and created['operation_grants']=={'example.read':['getEntries','getDetails']} and created['subject_id']=='fixture-service' and created['notification_address']=='fixture@example.invalid' and created['notification_language']=='de' and created['expires_at']>0
	button('copy').click(); expect(visible_dialog.locator('[data-service-copy-status]')).to_have_text(translations['service_token_copied']); assert page.evaluate('window.fixtureCopied')=='fixture-created-token'
	close('close'); assert all(not text for text in page.locator('[data-service-token-value]').all_text_contents())
	search_for('Fixture new',1)
	action('edit_service','Fixture new'); assert_modal(); expect(field('subject_id')).to_have_attribute('readonly',''); expect(field('label')).to_have_value('Fixture new'); assert json.loads(field('resource_constraints').input_value())==constraints
	expect(visible_dialog.locator('[data-operation-grant][value="getEntries"]')).to_be_checked(); expect(visible_dialog.locator('[data-operation-grant][value="getDetails"]')).to_be_checked()
	field('label').fill('Fixture changed'); field('expires_enabled').uncheck(); expect(field('expires_at')).to_be_disabled(); button('save').click(); expect(visible_dialog).to_have_count(0)
	updated=[call for call in get_calls(page) if call['mode']=='update_service'][-1]; assert updated['credential_id']=='new-id' and updated['expires_at'] is None and updated['resource_constraints']==constraints
	search_for('Fixture changed',1); action('rotate_service','Fixture changed'); assert_modal(); before=len(get_calls(page)); close(); assert len(get_calls(page))==before
	action('rotate_service','Fixture changed'); button('rotate_service').click(); expect(visible_dialog.locator('[data-service-token-value]')).to_have_text('fixture-rotated-token'); close('close')
	action('revoke','Fixture changed'); button('revoke').click(); expect(visible_dialog).to_have_count(0); expect(row.first).to_contain_text(translations['status_revoked'])
	row.first.locator('.mg-row-actions-trigger').click(); expect(page.locator('.mg-row-action-button:visible')).to_have_count(1); expect(page.locator('.mg-row-action-button:visible')).to_have_text(translations['delete']); page.locator('.mg-row-action-button:visible').click(); button('delete').click(); expect(visible_dialog).to_have_count(0); wait_count(page,0)
	reset.click(); wait_count(page,min(50,actual)); page.evaluate('(code)=>{window.denialStatus=code;window.denied=true;}', 200 if round_no%2==0 else 403); reload.click(); expect(add).to_be_disabled(); wait_count(page,0); assert page.locator('[data-service-token-value]:visible').count()==0
	page.evaluate('window.denied=false'); reload.click(); expect(add).to_be_enabled(); wait_count(page,min(50,actual))
	add.click(); assert_modal(); root.evaluate('e=>e.remove()'); expect(visible_dialog).to_have_count(0)
	assert not errors,errors
	return {'initial_total':actual,'calls':len(get_calls(page)),'lifecycle':'create, edit, rotate, revoke, delete, token/copy, cancel, input/server errors, permission denial/recovery, teardown','list_checks':'scope, search, sort, reset, columns, status, page 2' if count>=100 else 'scope, empty/short, search, reset'}

def exercise_personal(page, errors, count, round_no, width):
	from playwright.sync_api import expect
	root = page.locator('[data-keyharbor-user]')
	translations = json.loads(root.get_attribute('data-strings'))
	row = root.locator('.mg-table tbody tr.mg-row')
	toolbar = root.locator('[data-zone="toolbar"]')
	add, reload, reset = toolbar.locator('button').first, toolbar.locator('button').nth(1), toolbar.locator('button').last
	search = toolbar.locator('input[type=search]')
	status = root.locator('select[name=status]')
	scroll = root.locator('.mg-table-scroll')
	modal = page.locator('.md-surface:visible')
	field = lambda key: modal.locator('[data-field="'+key+'"]')
	button = lambda key: modal.locator('[data-md-button="'+key+'"]')
	def close(key='cancel'):
		button(key).click()
		expect(modal).to_have_count(0)
	def search_for(value, number):
		search.fill(value)
		last_call(page, {'mode':'list','search':value,'page':1})
		wait_count(page, number)
	def menu(label):
		row.filter(has_text=label).locator('.mg-row-actions-trigger').click()
		return page.locator('.mg-row-action-button:visible')
	def action(key, label):
		menu(label).filter(has_text=translations[key]).click()
		expect(modal).to_have_count(1)
	last_call(page, {'mode':'list','page':1,'pageSize':50,'sort':'created_at','direction':'desc'})
	wait_count(page, min(50, count))
	assert 'Demo User' in root.locator('[data-meta]').inner_text()
	assert not root.locator('.mg-paging,.keyharbor-card,.keyharbor-hero').count()
	assert search.get_attribute('aria-label') or search.get_attribute('title')
	if count > 100:
		for page_no, loaded in [(2,100),(3,count)]:
			scroll.evaluate('e=>e.scrollTop=e.scrollHeight')
			last_call(page,{'mode':'list','page':page_no,'pageSize':50})
			wait_count(page, loaded)
		assert len(set(row.all_text_contents())) == count
		before = len(get_calls(page))
		scroll.evaluate('e=>e.scrollTop=e.scrollHeight')
		page.wait_for_timeout(80)
		assert len(get_calls(page)) == before
		reload.click(); wait_count(page, 50)
		status.select_option('active'); last_call(page,{'status':'active','page':1}); wait_count(page,(count+2)//3)
		search_for('Credential 000',1)
		reset.click(); last_call(page,{'search':'','status':'','page':1}); wait_count(page,50)
		root.locator('th[data-mg-column-key=label] .mg-header-menu-trigger').click()
		page.locator('[data-mg-header-menu-action="sort-label-asc"]:visible').click()
		last_call(page,{'sort':'label','direction':'asc','page':1}); wait_count(page,50)
		expect(row.first).to_contain_text('Credential 000')
		root.locator('thead .mg-row-actions-trigger').click()
		page.locator('.mg-row-actions-header-section:visible input[type=checkbox]').first.uncheck()
		expect(root.locator('th[data-mg-column-key=label]')).to_have_count(0)
		reset.click(); expect(root.locator('th[data-mg-column-key=label]')).to_have_count(1)
		search_for('Credential 001',1)
		items=menu('Credential 001'); expect(items.filter(has_text=translations['rotate'])).to_be_disabled()
		page.keyboard.press('Escape')
		search_for('Credential 002',1)
		items=menu('Credential 002'); expect(items.filter(has_text=translations['edit'])).to_be_disabled(); expect(items.filter(has_text=translations['rotate'])).to_be_disabled(); expect(items.filter(has_text=translations['delete'])).to_be_enabled()
		page.keyboard.press('Escape')
		search_for('Credential 000',1)
		action('edit','Credential 000'); expect(field('authentication_mode')).to_be_disabled()
		expect(modal.locator('[data-service-grant][value="unavailable.old"]')).to_be_checked()
		modal.locator('[data-service-grant][value="unavailable.old"]').uncheck(); button('save').click(); expect(modal).to_have_count(0)
		updated=[call for call in get_calls(page) if call['mode']=='update'][-1]; assert updated['service_ids']==['example.read']
		reset.click(); wait_count(page,50)
	# New, no services, invalid fields, bearer/HMAC endpoint examples and one-time token.
	page.evaluate('window.noServices=true'); reload.click(); expect(add).to_be_disabled()
	page.evaluate('window.noServices=false'); reload.click(); expect(add).to_be_enabled()
	add.click(); expect(modal).to_have_count(1); expect(field('label')).to_be_focused()
	expect(field('notification_address')).to_have_value('demo@example.invalid')
	expect(field('notification_language')).to_have_value('en')
	expect(field('authentication_mode')).to_have_value('bearer')
	assert modal.locator('fieldset').first.evaluate('e=>{const a=e.querySelectorAll("label");return Math.abs(a[0].getBoundingClientRect().x-a[1].getBoundingClientRect().x)<1}')==(width<=620)
	before=len(get_calls(page)); button('save').click(); expect(modal.locator('.md-status-error')).to_contain_text(translations['validation_label_required']); assert len(get_calls(page))==before
	field('label').fill('Personal fixture'); button('save').click(); expect(modal.locator('.md-status-error')).to_contain_text(translations['validation_service_required'])
	modal.locator('[data-service-grant][value="example.read"]').check()
	expect(modal.locator('[data-endpoint-index]')).to_contain_text('Authorization: Bearer <PERSONAL_TOKEN>')
	field('authentication_mode').select_option('hmac'); expect(modal.locator('[data-endpoint-index]')).to_contain_text('X-BASE3-Signature: <HMAC_SHA256_SIGNATURE>')
	field('expires_enabled').check(); assert field('expires_at').input_value()
	field('notification_address').fill(''); button('save').click(); expect(modal.locator('.md-status-error')).to_contain_text(translations['validation_notification_required'])
	field('notification_address').fill('notify@example.invalid'); field('notification_language').fill('de'); field('expires_at').fill('2035-01-01T12:00')
	if round_no in (1,8): page.screenshot(path=str(SCREEN/(str(round_no)+'-personal-editor.png')))
	page.evaluate('window.failMutation=true'); button('save').click(); expect(modal.locator('.md-status-error')).to_contain_text(translations['error_invalid_input']); expect(field('label')).to_have_value('Personal fixture')
	page.evaluate('window.failMutation=false'); button('save').click(); expect(modal.locator('[data-token-value]')).to_have_text('fixture-personal-token'); expect(modal.locator('[data-token-mode-note]')).to_be_visible()
	created=[call for call in get_calls(page) if call['mode']=='create'][-1]
	assert created['authentication_mode']=='hmac' and created['service_ids']==['example.read'] and created['notification_address']=='notify@example.invalid' and created['notification_language']=='de' and created['expires_at']>0
	page.keyboard.press('Escape'); expect(modal).to_have_count(1)
	button('copy').click(); expect(modal.locator('[data-copy-status]')).to_have_text(translations['token_copied']); assert page.evaluate('window.fixtureCopied')=='fixture-personal-token'
	close('close'); assert all(not value for value in page.locator('[data-token-value]').all_text_contents())
	search_for('Personal fixture',1); action('edit','Personal fixture'); expect(field('authentication_mode')).to_be_disabled(); expect(field('authentication_mode')).to_have_value('hmac')
	field('label').fill('Personal changed'); field('expires_enabled').uncheck(); button('save').click(); expect(modal).to_have_count(0)
	updated=[call for call in get_calls(page) if call['mode']=='update'][-1]; assert updated['credential_id']=='personal-new' and updated['expires_at'] is None
	search_for('Personal changed',1); action('rotate','Personal changed'); before=len(get_calls(page)); close(); assert len(get_calls(page))==before
	action('rotate','Personal changed'); button('rotate').click(); expect(modal.locator('[data-token-value]')).to_have_text('fixture-personal-rotated'); close('close')
	action('revoke','Personal changed'); button('revoke').click(); expect(modal).to_have_count(0); expect(row).to_contain_text(translations['status_revoked'])
	action('delete','Personal changed'); before=len(get_calls(page)); close(); assert len(get_calls(page))==before
	action('delete','Personal changed'); button('delete').click(); expect(modal).to_have_count(0); wait_count(page,0)
	reset.click(); wait_count(page,min(50,count)); page.evaluate('(code)=>{window.denied=true;window.denialStatus=code;}',200 if round_no%2==0 else 403); reload.click(); expect(add).to_be_disabled(); wait_count(page,0); expect(root.locator('[data-meta]')).to_have_text('')
	page.evaluate('window.denied=false'); reload.click(); expect(add).to_be_enabled(); wait_count(page,min(50,count))
	add.click(); expect(modal).to_have_count(1); root.evaluate('e=>e.remove()'); expect(modal).to_have_count(0)
	assert not errors, errors
	return {'initial_total':count,'calls':len(get_calls(page)),'lifecycle':'personal CRUD, bearer/HMAC examples, grant removal, expiry, cancel, error, denial, token and teardown','list_checks':'scope, search, filters, sort, visibility, three pages and termination' if count>100 else 'scope, empty/short, search, reset'}

def exercise_encryption(page, errors, count, round_no, width):
	from playwright.sync_api import expect
	root=page.locator('[data-keyharbor-encryption]')
	rows=root.locator('.mg-table tbody tr.mg-row')
	modal=page.locator('.md-surface:visible')
	add=root.locator('.mg-inline-buttons button').first
	reload=root.locator('.mg-inline-buttons button').nth(1)
	search=root.locator('input[type="search"]')
	method=root.locator('select[name="method"]')
	reset=root.locator('[data-zone="toolbar"] button').last
	field=lambda name:modal.locator('[data-field="'+name+'"]')
	button=lambda name:modal.locator('[data-md-button="'+name+'"]')
	translations=root.evaluate('e=>JSON.parse(e.dataset.strings)')
	def find(text, expected):
		search.fill(text);expect(rows).to_have_count(expected)
	def action(key, text):
		rows.filter(has_text=text).locator('.mg-row-actions-trigger').click()
		page.locator('.mg-row-action-button:visible').filter(has_text=translations[key]).click()
		expect(modal).to_have_count(1)
	expect(rows).to_have_count(min(50,count))
	assert root.locator('.mg-paging,.mg-page-size,[data-targets-body]').count()==0
	if count>100:
		for p,n in [(2,100),(3,count)]:
			root.locator('.mg-table-scroll').evaluate('e=>e.scrollTop=e.scrollHeight');expect(rows).to_have_count(n)
			last_call(page,{'mode':'list','page':p,'pageSize':50})
		assert len(set(rows.all_text_contents()))==count
		before=len(get_calls(page));root.locator('.mg-table-scroll').evaluate('e=>e.scrollTop=e.scrollHeight');page.wait_for_timeout(100);assert len(get_calls(page))==before
		reload.click();expect(rows).to_have_count(50)
		method.select_option('xchacha20poly1305-v1');last_call(page,{'page':1,'method':'xchacha20poly1305-v1'});expect(rows).to_have_count(50)
		find('Profile 123',1);expect(rows).to_contain_text('profile-123')
		reset.click();expect(rows).to_have_count(50)
		root.locator('th[data-mg-column-key="label"] .mg-header-menu-trigger').click();page.locator('[data-mg-header-menu-action="sort-label-desc"]:visible').click()
		last_call(page,{'sort':'label','direction':'desc','page':1});expect(rows.first).to_contain_text('Profile 124')
		root.locator('thead .mg-row-actions-trigger').click();page.locator('.mg-row-actions-header-section:visible input[type=checkbox]').first.uncheck();expect(root.locator('th[data-mg-column-key="label"]')).to_have_count(0);reset.click();expect(root.locator('th[data-mg-column-key="label"]')).to_have_count(1)
		find('Profile 001',1);rows.locator('.mg-row-actions-trigger').click();assert not page.locator('.mg-row-action-button:visible').filter(has_text=translations['rotate']).count();page.keyboard.press('Escape');reset.click()
	add.click();expect(modal).to_have_count(1)
	before=len(get_calls(page));button('save').click();expect(modal.locator('.md-status-error')).to_contain_text(translations['validation_invalid_identifier']);assert len(get_calls(page))==before
	field('id').fill('new-profile');field('label').fill('New profile fixture');field('method').select_option('xchacha20poly1305-v1')
	modal.locator('[data-action="add-key"]').click();entry=modal.locator('[data-key-entry]').last
	entry.locator('[data-prop="id"]').fill('external-key');entry.locator('[data-prop="mode"]').select_option('env');entry.locator('[data-prop="name"]').fill('ENV_KEY')
	entry.locator('[data-prop="mode"]').select_option('file');entry.locator('[data-prop="path"]').fill('/fixture/key')
	entry.locator('[data-prop="mode"]').select_option('configuration');entry.locator('[data-prop="group"]').fill('config');entry.locator('[data-prop="key"]').fill('key')
	entry.locator('[data-action="discard-key"]').click();expect(modal.locator('[data-key-entry]')).to_have_count(0)
	page.evaluate('window.failMutation=true');button('save').click();expect(modal.locator('.md-status-error')).to_contain_text(translations['validation_profile_fields']);expect(field('label')).to_have_value('New profile fixture')
	page.evaluate('window.failMutation=false');button('save').click();expect(modal).to_have_count(0)
	save=[r for r in get_calls(page) if r['mode']=='save'][-1];assert save['profile']=={'id':'new-profile','label':'New profile fixture','method':'xchacha20poly1305-v1','key_id':'','keys':[]}
	find('New profile fixture',1);action('edit','New profile fixture');expect(field('id')).to_be_disabled();expect(field('method')).to_be_disabled();expect(modal.locator('[data-key-entry] [data-prop="id"]')).to_have_attribute('readonly','');expect(modal.locator('[data-key-entry] [data-prop="mode"]')).to_be_disabled()
	field('label').fill('Edited profile fixture');modal.locator('[data-action="add-key"]').click();entry=modal.locator('[data-key-entry]').last;entry.locator('[data-prop="id"]').fill('next-key');entry.locator('[data-prop="mode"]').select_option('file');entry.locator('[data-prop="path"]').fill('/fixture/next');button('save').click();expect(modal).to_have_count(0)
	assert [r for r in get_calls(page) if r['mode']=='save'][-1]['profile']['keys']==[{'id':'generated-new-profile','mode':'fixed'},{'id':'next-key','mode':'file','path':'/fixture/next'}]
	find('Edited profile fixture',1);action('rotate','Edited profile fixture');before=len(get_calls(page));button('cancel').click();expect(modal).to_have_count(0);assert len(get_calls(page))==before
	action('rotate','Edited profile fixture');button('rotate').click();expect(modal).to_have_count(0);expect(rows).to_contain_text('rotated-new-profile')
	page.evaluate('(status)=>{window.denied=true;window.denialStatus=status;}',200 if round_no%2==0 else 403);reload.click();expect(add).to_be_disabled();expect(rows).to_have_count(0)
	page.evaluate('window.denied=false');reload.click();expect(add).to_be_enabled();expect(rows).to_have_count(1)
	add.click();expect(modal).to_have_count(1);root.evaluate('e=>e.remove()');expect(modal).to_have_count(0);expect(page.locator('.md-root')).to_have_count(0)
	assert not errors,errors
	return {'initial_total':count,'calls':len(get_calls(page)),'lifecycle':'profile create, validation, source types, immutable keys, edit, rotation, cancel, denied access and teardown','list_checks':'three pages, termination, method filter, search, sort, column visibility' if count>100 else 'empty/short list, create and filter'}

if __name__=='__main__':
	scenarios=[(1280,'de',False,False,125),(1280,'en',False,True,125),(1024,'de',True,False,125),(1024,'en',True,True,125),(900,'de',False,False,125),(768,'en',False,True,125),(640,'de',True,False,125),(390,'en',True,True,125),(1280,'de',False,True,0),(390,'de',True,False,3)]
	results=[]
	with sync_playwright() as p:
		browser=p.chromium.launch(executable_path=os.environ.get('CHROMIUM_EXECUTABLE', '/usr/bin/chromium'),args=['--no-sandbox'],headless=True)
		for n,(width,lang,dev,reverse,count) in enumerate(scenarios,1):
			if len(sys.argv)>1 and int(sys.argv[1]) not in (0,n):continue
			ref,err=setup(browser,lang,'llm',width,900,dev,reverse,count); rm=metrics(ref)
			if n in (1,8,9,10):ref.screenshot(path=str(SCREEN/f'{n:02}-llm.png'))
			ref_dialog=inspect_dialog(ref,'llm',n)
			ref.close()
			for mode in ('personal','admin','service','encryption'):
				if len(sys.argv)>2 and mode!=sys.argv[2]:continue
				page,errors=setup(browser,lang,mode,width,900,dev,reverse,count)
				try:
					m=metrics(page); check_layout(rm,m,width)
					if n in (1,8,9,10): page.screenshot(path=str(SCREEN/f'{n:02}-{mode}.png'))
					current_dialog=inspect_dialog(page,mode,n); check_dialog_layout(ref_dialog,current_dialog)
					if mode=='personal':inspect_columns(page,count)
					result=exercise_encryption(page,errors,count,n,width) if mode=='encryption' else exercise_personal(page,errors,count,n,width) if mode=='personal' else exercise(page,errors,mode,count,n,width)
					results.append({'round':n,'mode':mode,'width':width,'language':lang,'source':'dev' if dev else 'assets','host_css':'last' if reverse else 'first','fixture_records':count,'dialog_metrics':current_dialog,'reference_dialog_metrics':ref_dialog,'metrics':{k:m[k]['rect'] for k in ['toolbar','filters','view','add','reload','search','reset','select','scroll']},**result})
					print('PASS',n,mode,width,lang,result,flush=True)
				except Exception:
					page.screenshot(path=str(SCREEN/f'failed-{n}-{mode}.png'))
					print('FAIL',n,mode,'errors',errors,'last calls',get_calls(page)[-5:],flush=True); raise
				finally:page.close()
			(OUTPUT/('browser-results-'+str(n)+'.json')).write_text(json.dumps([result for result in results if result['round']==n],indent=2))
		browser.close()
	print('ALL PASS',len(results),'UI scenarios',flush=True)
