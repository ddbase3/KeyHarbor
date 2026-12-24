<?php

/***********************************************************************
 * This file is part of KeyHarbor for BASE3 Framework.
 *
 * KeyHarbor manages durable API credentials for BASE3 applications.
 * It provides secure credential lifecycle and encryption profiles.
 * Authorization and credential subjects follow existing shared contracts.
 *
 * Developed by Daniel Dahme
 * Licensed under GPL-3.0-or-later
 * https://www.gnu.org/licenses/gpl-3.0.en.html
 *
 * https://base3.de/v/keyharbor
 * https://github.com/ddbase3/KeyHarbor
 **********************************************************************/

$error = (string)$this->_['errorCode'];
$translations = $this->_['translations'];
$id = uniqid('keyharbor-encryption-');
$e = static fn($value): string => htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$t = static function(string $key) use ($translations): string {
	if (!isset($translations[$key]) || trim((string)$translations[$key]) === '') {
		throw new \UnexpectedValueException('Missing KeyHarbor translation: ' . $key);
	}
	return (string)$translations[$key];
};
?>
<link rel="stylesheet" href="<?php echo $e($this->_['gridCssUrl']); ?>">
<link rel="stylesheet" href="<?php echo $e($this->_['dialogCssUrl']); ?>">
<link rel="stylesheet" href="<?php echo $e($this->_['cssUrl']); ?>">
<div
	id="<?php echo $e($id); ?>"
	class="keyharbor-credential-admin"
	data-keyharbor-encryption
	data-methods="<?php echo $e(json_encode($this->_['methods'], JSON_THROW_ON_ERROR)); ?>"
	data-service-url="<?php echo $e($this->_['service']); ?>"
	data-grid-url="<?php echo $e($this->_['gridJsUrl']); ?>"
	data-dialog-url="<?php echo $e($this->_['dialogJsUrl']); ?>"
	data-strings="<?php echo $e(
		json_encode(
			$translations,
			JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR
		)
	); ?>"
>
	<h3><?php echo $e($t('title')); ?></h3>
	<p><?php echo $e($t('lead')); ?></p>
	<?php if ($error !== ''): ?>
		<div class="keyharbor-app"><div class="keyharbor-alert keyharbor-alert-error" role="alert"><?php echo $e($t('error_' . $error)); ?></div></div>
	<?php else: ?>
		<div data-grid></div>
		<div data-status role="status"></div>
		<template data-editor>
			<div class="keyharbor-credential-form">
				<fieldset>
					<legend><?php echo $e($t('general')); ?></legend>
					<label><span><?php echo $e($t('id')); ?></span><input data-field="id" maxlength="128" autocomplete="off" required></label>
					<label><span><?php echo $e($t('label')); ?></span><input data-field="label" maxlength="200" required></label>
					<label><span><?php echo $e($t('method')); ?></span><select data-field="method"></select></label>
					<label><span><?php echo $e($t('active_key')); ?></span><select data-field="key_id"></select></label>
				</fieldset>
				<fieldset>
					<legend><?php echo $e($t('keys_title')); ?></legend>
					<p class="keyharbor-credential-full keyharbor-credential-hint"><?php echo $e($t('keys_help')); ?></p>
					<div class="keyharbor-credential-full" data-key-list></div>
					<div class="keyharbor-credential-full"><button type="button" class="mg-button" data-action="add-key"><?php echo $e($t('add_key')); ?></button></div>
				</fieldset>
			</div>
		</template>
	<?php endif; ?>
</div>
<?php if ($error === ''): ?>
<script>
(async function() {
	'use strict';
	const root = document.getElementById(<?php echo json_encode(
		$id,
		JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR
	); ?>);
	if (!root || root.dataset.ready === '1' || !root.isConnected) return;
	root.dataset.ready = '1';
	const translations = JSON.parse(root.dataset.strings);
	const t = key => {
		if (typeof translations[key] !== 'string' || !translations[key].trim()) throw new Error('Missing KeyHarbor translation: ' + key);
		return translations[key];
	};
	const strings = prefix => Object.fromEntries(Object.entries(translations).filter(([key]) => key.startsWith(prefix)).map(([key, value]) => [key.slice(prefix.length), value]));
	const endpoint = root.dataset.serviceUrl;
	const status = root.querySelector('[data-status]');
	const editor = root.querySelector('[data-editor]').content.firstElementChild.cloneNode(true);
	const keysList = editor.querySelector('[data-key-list]');
	const fieldByName = name => editor.querySelector('[data-field="' + name + '"]');
	const fields = { id: fieldByName('id'), label: fieldByName('label'), method: fieldByName('method'), keyId: fieldByName('key_id') };
	const lifetime = new AbortController();
	let grid = null;
	let dialog = null;
	let observer = null;
	let methods = null;
	let editing = null;
	let addButton = null;
	let pending = false;
	let destroyed = false;
	const live = () => !destroyed && root.isConnected;

	function element(tag, value = '') {
		const node = document.createElement(tag);
		node.textContent = String(value ?? '');
		return node;
	}
	function node(tag, className, content) {
		const result = element(tag, content);
		if (className) result.className = className;
		return result;
	}
	function setStatus(message, error = false) {
		if (!live()) return;
		status.dataset.error = error ? '1' : '0';
		status.textContent = message;
	}
	function setPending(value) {
		pending = value;
		if (addButton) addButton.disabled = value || methods === null;
		if (live() && dialog) dialog.execute('setBusy', value);
		for (const fieldset of editor.querySelectorAll('fieldset')) fieldset.disabled = value;
	}
	function responseError(data) {
		const code = data?.error_code;
		let message;
		if (code === 'validation' && typeof data.validation_reason === 'string' && translations['validation_' + data.validation_reason]) message = t('validation_' + data.validation_reason);
		else if (code === 'internal_error') message = t('error_internal') + ' ' + (data.error_id || '');
		else message = translations['error_' + code] || t('error_unavailable');
		const error = new Error(message);
		if (code === 'access_denied' || code === 'not_authenticated') error.status = 403;
		return error;
	}
	async function post(payload) {
		let response;
		try {
			response = await fetch(endpoint, {
				method: 'POST', credentials: 'same-origin', cache: 'no-store', signal: lifetime.signal,
				headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
				body: JSON.stringify(payload)
			});
		} catch (error) { throw new Error(t('error_unavailable')); }
		if (response.status === 401 || response.status === 403) throw responseError({ error_code: 'access_denied' });
		let result;
		try { result = await response.json(); } catch (error) { throw new Error(t('error_invalid_response')); }
		if (!response.ok || result?.ok !== true) throw responseError(result);
		return result;
	}
	function openDialog(title, content, buttons) {
		dialog.execute('setTitle', title);
		dialog.execute('setContent', content);
		dialog.execute('setButtons', buttons);
		dialog.execute('clearStatus');
		dialog.open();
	}
	const cancel = () => ({ key: 'cancel', label: t('cancel'), action: 'close' });
	function clearEditor() {
		editing = null;
		for (const control of Object.values(fields)) control.value = '';
		keysList.replaceChildren();
	}
	function option(value, label) {
		const result = node('option', '', label);
		result.value = value;
		return result;
	}
	function field(label, name, value) {
		const wrapper = node('label');
		wrapper.appendChild(node('span', '', label));
		const input = node('input');
		input.dataset.prop = name;
		input.type = 'text';
		input.autocomplete = 'off';
		input.value = value || '';
		wrapper.appendChild(input);
		return wrapper;
	}
	function updateActiveKey() {
		const previous = fields.keyId.value;
		fields.keyId.textContent = '';
		keysList.querySelectorAll('[data-key-entry]').forEach((entry) => {
			const id = entry.querySelector('[data-prop="id"]').value.trim();
			if(id && !Array.from(fields.keyId.options).some((item) => item.value === id)) {
				fields.keyId.appendChild(option(id, id));
			}
		});
		if(Array.from(fields.keyId.options).some((item) => item.value === previous)) {
			fields.keyId.value = previous;
		}
	}
	function addKey(data, persisted) {
		const definition = data || { id: '', mode: 'fixed' };
		const locked = persisted === true;
		const block = node('fieldset');
		block.dataset.keyEntry = 'true';
		if(locked) { block.dataset.persisted = 'true'; }
		const header = block;
		header.append(element('legend', t('key_id')));
		header.appendChild(field(t('key_id'), 'id', definition.id || ''));
		const keyIdInput = header.querySelector('input');
		keyIdInput.readOnly = locked;
		if(!locked) { keyIdInput.addEventListener('input', updateActiveKey); }
		const source = node('label');
		source.appendChild(node('span', '', t('source')));
		const select = node('select');
		select.dataset.prop = 'mode';
		[['fixed','source_fixed'],['env','source_env'],['file','source_file'],['configuration','source_configuration']].forEach(([value, key]) => {
			select.appendChild(option(value, t(key)));
		});
		select.value = definition.mode || 'env';
		select.disabled = locked;
		source.appendChild(select);
		header.appendChild(source);
		if(!locked) {
			const discardKey = node('button', 'mg-button', t('cancel'));
			discardKey.type = 'button';
			discardKey.dataset.action = 'discard-key';
			discardKey.setAttribute('aria-label', t('cancel') + ': ' + (definition.id || t('key_id')));
			header.appendChild(discardKey);
		}
		const details = node('div', 'keyharbor-credential-full');
		header.appendChild(details);
		function showSourceFields() {
			details.textContent = '';
			const mode = select.value;
			keyIdInput.placeholder = mode === 'fixed' && !locked ? t('fixed_key_id_hint') : '';
			if(mode === 'env') { details.appendChild(field(t('env_name'), 'name', definition.name)); }
			if(mode === 'file') { details.appendChild(field(t('file_path'), 'path', definition.path)); }
			if(mode === 'configuration') {
				details.appendChild(field(t('config_group'), 'group', definition.group));
				details.appendChild(field(t('config_key'), 'key', definition.key));
			}
			if(mode === 'fixed' && !locked) {
				details.appendChild(node('small', 'keyharbor-credential-hint', t('fixed_secret_help')));
			}
			for (const input of details.querySelectorAll('input')) input.readOnly = locked;
		}
		select.addEventListener('change', () => {
			definition.name = ''; definition.path = ''; definition.group = ''; definition.key = '';
			showSourceFields();
		});
		showSourceFields();
		keysList.appendChild(block);
		updateActiveKey();
		return block;
	}
	function collectKeys() {
		return Array.from(keysList.querySelectorAll('[data-key-entry]')).map((entry) => {
			const result = {};
			entry.querySelectorAll('[data-prop]').forEach((input) => {
				result[input.dataset.prop] = input.value.trim();
			});
			return result;
		});
	}
	function openEditor(profile = null) {
		if (!live() || pending || methods === null) return;
		clearEditor();
		editing = profile;
		fields.id.value = profile?.id || '';
		fields.id.disabled = Boolean(profile);
		fields.label.value = profile?.label || '';
		fields.method.replaceChildren(option('', t('choose_method')), ...methods.map(method => option(method, method)));
		fields.method.value = profile?.method || '';
		fields.method.disabled = Boolean(profile);
		for (const key of profile?.keys || []) addKey({ ...key }, true);
		fields.keyId.value = profile?.key_id || '';
		openDialog(t(profile ? 'edit_title' : 'create_title'), editor, [cancel(), { key: 'save', label: t('save'), primary: true, action: saveProfile }]);
	}
	async function saveProfile() {
		const keys = collectKeys();
		const profile = { id: fields.id.value.trim(), label: fields.label.value.trim(), method: fields.method.value, key_id: fields.keyId.value, keys };
		if (!profile.id) { fields.id.focus(); throw new Error(t('validation_invalid_identifier')); }
		if (!profile.label || !profile.method) { (!profile.label ? fields.label : fields.method).focus(); throw new Error(t('validation_profile_fields')); }
		if (editing && !keys.length) throw new Error(t('validation_keys_list'));
		const autoActive = !editing && (!keys.length || (keys.length === 1 && keys[0].mode === 'fixed'));
		if (!profile.key_id && !autoActive) { fields.keyId.focus(); throw new Error(t('validation_active_key_missing')); }
		await mutate({ mode: 'save', profile });
	}
	function confirmRotation(profile) {
		if (!live() || pending || methods === null) return;
		const content = element('div');
		content.append(element('p', profile.label), element('p', t('keys_help')));
		openDialog(t('rotate'), content, [cancel(), { key: 'rotate', label: t('rotate'), primary: true, action: () => mutate({ mode: 'rotate', profile_id: profile.id }) }]);
	}
	async function mutate(payload) {
		if (!live() || pending || methods === null) return;
		setPending(true);
		try {
			const result = await post(payload);
			if (!live()) return;
			if (payload.mode === 'rotate' && (typeof result.key_id !== 'string' || !result.key_id)) throw new Error(t('error_invalid_response'));
			setStatus(t('saved') + (payload.mode === 'rotate' ? ' ' + result.key_id : ''));
			setPending(false);
			dialog.close();
			await grid.reload({ page: 1 });
		} catch (error) {
			if (!live()) return;
			if (error.status === 403) {
				methods = null;
				setPending(false);
				dialog.close();
				await grid.reload({ page: 1 });
			}
			if (live()) throw error;
		} finally { if (live()) setPending(false); }
	}
	function destroy() {
		if (destroyed) return;
		destroyed = true;
		lifetime.abort();
		observer?.disconnect();
		window.removeEventListener('pagehide', destroy);
		clearEditor();
		methods = null;
		grid?.destroy();
		dialog?.destroy();
	}
	try {
		observer = new MutationObserver(() => { if (!root.isConnected) destroy(); });
		observer.observe(document.body, { childList: true, subtree: true });
		window.addEventListener('pagehide', destroy, { once: true });
		const gridModule = await import(new URL(root.dataset.gridUrl, document.baseURI).href);
		if (!live()) { destroy(); return; }
		const dialogModule = await import(new URL(root.dataset.dialogUrl, document.baseURI).href);
		if (!live()) { destroy(); return; }
		dialog = dialogModule.createStandardDialog({
			id: root.id + '_dialog', strings: strings('cs_dialog_'), size: 'large', title: t('create_title'),
			content: editor, closeButtonPlugin: { label: t('close') }, statusPlugin: { renderEmpty: false }, buttons: []
		});
		dialog.init();
		dialog.events.on('beforeClose', event => { if (pending) event.preventDefault(); });
		dialog.events.on('afterClose', clearEditor);
		editor.addEventListener('click', event => {
			const action = event.target.closest('[data-action]');
			if (!action || pending) return;
			if (action.dataset.action === 'add-key') addKey({ mode: 'fixed' }).querySelector('[data-prop="id"]').focus();
			if (action.dataset.action === 'discard-key') {
				const entry = action.closest('[data-key-entry]');
				if (entry && !entry.dataset.persisted) { entry.remove(); updateActiveKey(); }
			}
		});
		gridModule.addControlIcon(editor.querySelector('[data-action="add-key"]'), 'plus-lg');
		const gridStrings = strings('cs_grid_');
		const actions = {
			name: 'encryptionProfileActions',
			layoutContributions: [{ zone: 'toolbar', order: 5, render() {
				const wrapper = element('div');
				wrapper.className = 'mg-inline-buttons';
				addButton = element('button', t('create'));
				const reload = element('button', t('refresh'));
				addButton.type = reload.type = 'button';
				addButton.className = 'mg-button keyharbor-credential-add';
				addButton.disabled = pending || methods === null;
				reload.className = 'mg-button';
				addButton.addEventListener('click', () => openEditor());
				reload.addEventListener('click', async () => {
					await grid.reload({ page: 1 });
					if (live() && !grid.getState().data.error) setStatus(t('refreshed'));
				});
				wrapper.append(gridModule.addControlIcon(addButton, 'plus-lg'), gridModule.addControlIcon(reload, 'arrow-clockwise'));
				return wrapper;
			} }]
		};
		const adapter = new gridModule.AjaxAdapter({
			url: endpoint, method: 'POST', headers: { 'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json' }, fetchOptions: { credentials: 'same-origin', cache: 'no-store', signal: lifetime.signal },
			mapRequest(request) {
				const filters = grid.getState().filters || {};
				return { mode: 'list', page: request.page, pageSize: request.pageSize, search: request.search, sort: request.sortKey, direction: request.sortDirection, method: filters.method || '' };
			},
			mapResponse(response) {
				if (response?.ok !== true) throw responseError(response);
				if (!Array.isArray(response.profiles) || !Array.isArray(response.methods) || !response.methods.every(method => typeof method === 'string') || !Number.isInteger(response.total) || response.total < 0) throw new Error(t('error_invalid_response'));
				if (!response.profiles.every(profile => profile && ['id', 'label', 'method', 'key_id'].every(key => typeof profile[key] === 'string') && Array.isArray(profile.keys) && profile.key_count === profile.keys.length)) throw new Error(t('error_invalid_response'));
				return { rows: response.profiles, total: response.total };
			}
		});
		const sortOptions = fields => ({ sortOptions: fields.map(pair => ({ key: pair[0], label: t(pair[1]) })) });
		const selectOptions = [{ value: '', label: t('method_all') }, ...JSON.parse(root.dataset.methods).map(method => ({ value: method, label: method }))];
		grid = new gridModule.ModularGrid(root.querySelector('[data-grid]'), {
			strings: gridStrings,
			layout: { type: 'stack', children: [{ type: 'zone', key: 'toolbar' }, { type: 'zone', key: 'filters' }, { type: 'view', key: 'main', className: 'mg-admin-table-view' }, { type: 'zone', key: 'footerInfo' }] },
			adapter, dataMode: 'server', server: { searchDebounceMs: 220, watchStateKeys: ['query', 'filters'] },
			features: { paging: false }, pageSize: 50, sort: { key: 'id', direction: 'asc' },
			plugins: [actions, gridModule.SearchPlugin, gridModule.FiltersPlugin, gridModule.HeaderMenuPlugin, gridModule.InfoPlugin, gridModule.ActionStatusPlugin, gridModule.ColumnVisibilityPlugin, gridModule.ResetPlugin, gridModule.RowActionsPlugin, gridModule.InfiniteScrollPlugin],
			pluginOptions: {
				search: { zone: 'toolbar', order: 10, label: t('search'), placeholder: gridStrings.searchPlaceholder },
				reset: { zone: 'toolbar', order: 20, label: gridStrings.reset, sections: ['query', 'filters', 'columns'] },
				filters: { zone: 'filters', order: 10, stateKey: 'filters', showClearButton: true, clearLabel: gridStrings.clearFilters, fields: [
					{ key: 'method', label: t('method'), type: 'select', options: selectOptions }
				] },
				columnVisibility: { zone: '' },
				info: { zone: 'footerInfo', order: 10, displayMode: 'loaded' },
				actionStatus: { zone: 'footerInfo', order: 20, element: status },
				rowActions: {
					headerMenu: { enabled: true, items: [{ type: 'columnVisibility', label: gridStrings.columns, showReset: true, resetLabel: gridStrings.resetColumns }] },
					items: [
						{ key: 'edit', label: t('edit'), onClick: ({ row }) => openEditor(row) },
						{ key: 'rotate', icon: 'arrow-clockwise', label: t('rotate'), isVisible: ({ row }) => row.keys.some(key => key.id === row.key_id && key.mode === 'fixed'), onClick: ({ row }) => confirmRotation(row) }
					]
				},
				infiniteScroll: { threshold: 180, pageSize: 50, containerSelector: '.mg-table-scroll' }
			},
			columns: [
				{ key: 'label', label: t('label'), width: 260, headerMenu: sortOptions([['label', 'label'], ['id', 'id']]), render(value, row) {
					const cell = node('div', 'keyharbor-credential-cell');
					cell.append(gridModule.createCellLabel(value), element('small', row.id));
					return cell;
				} },
				{ key: 'method', label: t('method'), width: 245, render(value) { return gridModule.createCellPill(value, { tone: 'category' }); } },
				{ key: 'key_id', label: t('active_key'), width: 280 },
				{ key: 'key_count', label: t('keys'), width: 115 }
			]
		});
		grid.events.on('data:after-load', event => { if (live()) methods = event.result.payload.methods; });
		grid.events.on('data:loaded', () => { if (live()) setPending(pending); });
		grid.events.on('data:error', event => {
			if (!live()) return;
			if (event.status === 401 || event.status === 403) {
				methods = null;
				setPending(false);
				dialog.close();
			}
			setStatus(event.error || t('error_unavailable'), true);
		});
		await grid.init();
	} catch (error) {
		if (live()) {
			setStatus(t('error_unavailable'), true);
			destroy();
			if (root.isConnected) root.append(status);
		}
	}
})();
</script>
<?php endif; ?>
