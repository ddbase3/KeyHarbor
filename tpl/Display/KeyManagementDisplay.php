<?php
$error = (string)$this->_['error'];
$translations = $this->_['translations'];
$id = uniqid('keyharbor-user-');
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
	data-keyharbor-user
	data-service-url="<?php echo $e($this->_['service']); ?>"
	data-grid-url="<?php echo $e($this->_['gridJsUrl']); ?>"
	data-dialog-url="<?php echo $e($this->_['dialogJsUrl']); ?>"
	data-strings="<?php echo $e(json_encode($translations, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)); ?>"
>
	<h3><?php echo $e($t('title')); ?></h3>
	<p><?php echo $e($t('lead')); ?></p>
	<?php if ($error !== ''): ?>
		<div class="keyharbor-app">
			<div class="keyharbor-alert keyharbor-alert-error" role="alert">
				<strong><?php echo $e($t('unavailable')); ?></strong>
				<span><?php echo $e($error); ?></span>
			</div>
		</div>
	<?php else: ?>
		<div data-grid></div>
		<div data-status role="status"></div>
		<span data-meta></span>
		<template data-editor>
			<div class="keyharbor-credential-form" data-editor-content>
				<input type="hidden" data-field="credential_id">
				<fieldset>
					<legend><?php echo $e($t('general')); ?></legend>
					<label>
						<span><?php echo $e($t('label')); ?></span>
						<input type="text" maxlength="255" autocomplete="off" required data-field="label" placeholder="<?php echo $e($t('label_placeholder')); ?>" aria-describedby="<?php echo $e($id); ?>-label-help">
						<small class="keyharbor-credential-hint" id="<?php echo $e($id); ?>-label-help"><?php echo $e($t('label_help')); ?></small>
					</label>
					<label>
						<span><?php echo $e($t('authentication_mode')); ?></span>
						<select data-field="authentication_mode" aria-describedby="<?php echo $e($id); ?>-auth-help">
							<option value="bearer"><?php echo $e($t('authentication_bearer')); ?></option>
							<option value="hmac"><?php echo $e($t('authentication_hmac')); ?></option>
						</select>
						<small class="keyharbor-credential-hint" id="<?php echo $e($id); ?>-auth-help"><?php echo $e($t('authentication_help')); ?></small>
					</label>
					<label>
						<span><?php echo $e($t('notification_address')); ?></span>
						<input type="text" maxlength="512" autocomplete="email" data-field="notification_address" placeholder="user@example.org" aria-describedby="<?php echo $e($id); ?>-notification-help">
						<small class="keyharbor-credential-hint" id="<?php echo $e($id); ?>-notification-help"><?php echo $e($t('notification_help')); ?></small>
					</label>
					<label>
						<span><?php echo $e($t('language')); ?></span>
						<input type="text" maxlength="24" autocomplete="off" data-field="notification_language" placeholder="en">
					</label>
					<label class="keyharbor-credential-checkbox">
						<input type="checkbox" data-field="expires_enabled">
						<span><?php echo $e($t('set_expiration')); ?></span>
					</label>
					<label>
						<span><?php echo $e($t('expiration')); ?></span>
						<input type="datetime-local" data-field="expires_at" disabled aria-describedby="<?php echo $e($id); ?>-expiry-help">
						<small class="keyharbor-credential-hint" id="<?php echo $e($id); ?>-expiry-help"><?php echo $e($t('expiration_help')); ?></small>
					</label>
				</fieldset>
				<fieldset>
					<legend><?php echo $e($t('service_grants')); ?></legend>
					<p class="keyharbor-credential-full keyharbor-credential-hint"><?php echo $e($t('service_grants_help')); ?></p>
					<div class="keyharbor-credential-full keyharbor-service-list" data-service-list></div>
				</fieldset>
			</div>
		</template>
		<template data-token>
			<div class="keyharbor-app" data-token-content>
				<div class="keyharbor-alert keyharbor-alert-warning">
					<strong><?php echo $e($t('secret_warning_title')); ?></strong>
					<span><?php echo $e($t('secret_warning_text')); ?></span>
				</div>
				<pre class="keyharbor-token" data-token-value tabindex="0"></pre>
				<div class="keyharbor-alert" data-token-mode-note hidden></div>
				<div class="keyharbor-copy-status" data-copy-status aria-live="polite"></div>
			</div>
		</template>
	<?php endif; ?>
</div>
<?php if ($error === ''): ?>
<script>
(async function() {
	'use strict';
	const root = document.getElementById(<?php echo json_encode($id, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR); ?>);
	if (!root || root.dataset.ready === '1' || !root.isConnected) return;
	root.dataset.ready = '1';
	const translations = JSON.parse(root.dataset.strings);
	const t = (key, replacements = {}) => {
		const translated = translations[key];
		if (typeof translated !== 'string' || !translated.trim()) throw new Error('Missing KeyHarbor translation: ' + key);
		return Object.entries(replacements).reduce((value, [name, replacement]) => value.split('{' + name + '}').join(String(replacement)), translated);
	};
	const strings = prefix => Object.fromEntries(Object.entries(translations).filter(([key]) => key.startsWith(prefix)).map(([key, value]) => [key.slice(prefix.length), value]));
	const endpoint = root.dataset.serviceUrl;
	const status = root.querySelector('[data-status]');
	const meta = root.querySelector('[data-meta]');
	const editor = root.querySelector('[data-editor]').content.firstElementChild.cloneNode(true);
	const tokenContent = root.querySelector('[data-token]').content.firstElementChild.cloneNode(true);
	const field = name => editor.querySelector('[data-field="' + name + '"]');
	const serviceList = editor.querySelector('[data-service-list]');
	const tokenValue = tokenContent.querySelector('[data-token-value]');
	const copyStatus = tokenContent.querySelector('[data-copy-status]');
	const tokenModeNote = tokenContent.querySelector('[data-token-mode-note]');
	const fields = {
		id: field('credential_id'), label: field('label'), authenticationMode: field('authentication_mode'),
		notificationAddress: field('notification_address'), notificationLanguage: field('notification_language'),
		expiresEnabled: field('expires_enabled'), expiresAt: field('expires_at')
	};
	const lifetime = new AbortController();
	let grid = null;
	let dialog = null;
	let tokenDialog = null;
	let observer = null;
	let services = null;
	let profile = null;
	let addButton = null;
	let pending = false;
	let destroyed = false;

	const live = () => !destroyed && root.isConnected;

	function element(tag, value = '') {
		const node = document.createElement(tag);
		node.textContent = String(value ?? '');
		return node;
	}

	function setStatus(message, error = false) {
		if (!live()) return;
		status.dataset.error = error ? '1' : '0';
		status.textContent = message;
	}

	function setPending(value) {
		pending = value;
		if (addButton) addButton.disabled = value || !services?.length;
		if (addButton) addButton.title = services?.length ? '' : t('no_services_available');
		if (live() && dialog) dialog.execute('setBusy', value);
		for (const fieldset of editor.querySelectorAll('fieldset')) fieldset.disabled = value;
	}

	function responseError(data) {
		const code = data?.error_code;
		const message = code === 'internal_error' ? t('error_internal', { id: data.error_id || '-' }) : (translations['error_' + code] || t('request_failed'));
		const error = new Error(message);
		if (code === 'access_denied' || code === 'not_authenticated') error.status = 403;
		return error;
	}

	async function post(payload) {
		let response;
		try {
			response = await fetch(endpoint, {
				method: 'POST', credentials: 'same-origin', cache: 'no-store', signal: lifetime.signal,
				headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json' },
				body: JSON.stringify(payload)
			});
		} catch (error) { throw new Error(t('request_failed')); }
		if (response.status === 401 || response.status === 403) throw responseError({ error_code: 'access_denied' });
		let result;
		try { result = await response.json(); } catch (error) { throw new Error(t('invalid_response')); }
		if (!response.ok || result?.ok !== true) throw responseError(result);
		if (!live()) throw new DOMException('Aborted', 'AbortError');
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
	const statusLabel = key => t('status_' + key);
	const formatDate = timestamp => new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(Number(timestamp) * 1000));
	const serviceById = id => services?.find(service => service.service_id === id);

	function toLocalDateTime(timestamp) {
		const date = new Date(Number(timestamp) * 1000);
		return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
	}

	function updateExpiration() {
		fields.expiresAt.disabled = !fields.expiresEnabled.checked;
		fields.expiresAt.required = fields.expiresEnabled.checked;
		fields.notificationAddress.required = fields.expiresEnabled.checked;
		if (fields.expiresEnabled.checked && !fields.expiresAt.value) {
			fields.expiresAt.value = toLocalDateTime(Math.floor(Date.now() / 1000) + 90 * 24 * 3600);
		}
	}

	function clearEditor() {
		for (const control of editor.querySelectorAll('input, select')) {
			if (control.type === 'checkbox') control.checked = false;
			else control.value = '';
		}
		serviceList.replaceChildren();
	}

	function openEditor(credential = null) {
		if (pending || services === null || !live() || (!credential && services.length === 0)) return;
		const existing = credential !== null;
		fields.id.value = existing ? credential.id : '';
		fields.label.value = existing ? credential.label : '';
		fields.authenticationMode.value = existing ? credential.auth_mode : 'bearer';
		fields.authenticationMode.disabled = existing;
		fields.notificationAddress.value = existing ? credential.notification_address : profile.email;
		fields.notificationLanguage.value = existing ? credential.notification_language : (profile.language || 'en');
		fields.expiresEnabled.checked = existing && credential.expires_at != null;
		fields.expiresAt.value = fields.expiresEnabled.checked ? toLocalDateTime(credential.expires_at) : '';
		updateExpiration();
		renderServiceOptions(credential);
		openDialog(t(existing ? 'editor_edit_title' : 'editor_create_title'), editor, [cancel(), {
			key: 'save', label: t(existing ? 'save_changes' : 'create'), primary: true,
			busyLabel: t(existing ? 'saving' : 'creating'), action: saveEditor
		}]);
		fields.label.focus();
	}

	function validationError(key, control = null) {
		dialog.execute('setStatus', { message: t(key), type: 'error' });
		control?.focus();
	}

	async function saveEditor() {
		if (pending || services === null || !live()) return;
		dialog.execute('clearStatus');
		if (!fields.label.value.trim()) return validationError('validation_label_required', fields.label);
		if (fields.expiresEnabled.checked && !fields.expiresAt.value) return validationError('validation_expiration_required', fields.expiresAt);
		if (fields.expiresEnabled.checked && !fields.notificationAddress.value.trim()) return validationError('validation_notification_required', fields.notificationAddress);
		const serviceIds = Array.from(serviceList.querySelectorAll('[data-service-grant]:checked')).map(input => input.value);
		if (serviceIds.length === 0) return validationError('validation_service_required', serviceList.querySelector('input'));
		const expiresAt = fields.expiresEnabled.checked ? Math.floor(new Date(fields.expiresAt.value).getTime() / 1000) : null;
		if (expiresAt !== null && !Number.isFinite(expiresAt)) return validationError('validation_expiration_invalid', fields.expiresAt);
		const mode = fields.id.value ? 'update' : 'create';
		await mutate({
			mode, credential_id: fields.id.value, label: fields.label.value,
			authentication_mode: fields.authenticationMode.value, notification_address: fields.notificationAddress.value,
			notification_language: fields.notificationLanguage.value, expires_at: expiresAt, service_ids: serviceIds
		}, mode === 'create' ? 'created_success' : 'updated_success');
	}

	function confirmAction(row, mode) {
		if (pending || services === null || !live()) return;
		const messages = { rotate: 'rotated_success', revoke: 'revoked_success', delete: 'deleted_success' };
		const busy = { rotate: 'rotating', revoke: 'revoking', delete: 'deleting' };
		openDialog(t(mode), element('p', t('confirm_' + mode, { credential: row.label || t('credential_fallback') })), [cancel(), {
			key: mode, label: t(mode), danger: mode !== 'rotate', primary: mode === 'rotate', busyLabel: t(busy[mode]),
			action: () => mutate({ mode, credential_id: row.id }, messages[mode])
		}]);
	}

	async function mutate(payload, message) {
		if (pending || services === null || !live()) return;
		dialog.execute('clearStatus');
		setPending(true);
		try {
			const result = await post(payload);
			if (!live()) return;
			const issued = payload.mode === 'create' || payload.mode === 'rotate';
			const valid = payload.mode === 'delete' ? result.credential_id === payload.credential_id :
				(issued ? typeof result.token === 'string' && result.token.length > 0 && ['bearer', 'hmac'].includes(result.credential?.auth_mode) : result.credential?.id === payload.credential_id);
			if (!valid) throw new Error(t('invalid_response'));
			setStatus(t(message));
			setPending(false);
			dialog.close();
			if (issued) {
				tokenValue.textContent = result.token;
				copyStatus.textContent = '';
				const hmac = result.credential.auth_mode === 'hmac';
				tokenModeNote.hidden = !hmac;
				tokenModeNote.textContent = hmac ? t('hmac_usage') : '';
				tokenDialog.open();
				tokenValue.focus();
			}
			await grid.reload({ page: 1 });
		} catch (error) {
			if (!live()) return;
			if (error.status === 403) {
				setPending(false);
				await grid.reload({ page: 1 });
				if (!live()) return;
			}
			throw error;
		} finally { if (live()) setPending(false); }
	}

	async function copyToken() {
		const token = tokenValue.textContent;
		if (!live() || !token) return;
		try {
			if (navigator.clipboard && window.isSecureContext) {
				await navigator.clipboard.writeText(token);
			} else {
				const area = document.createElement('textarea');
				area.value = token;
				area.style.position = 'fixed';
				area.style.opacity = '0';
				tokenContent.append(area);
				try {
					area.select();
					if (!document.execCommand('copy')) throw new Error();
				} finally { area.value = ''; area.remove(); }
			}
			if (live() && tokenValue.textContent === token) copyStatus.textContent = t('token_copied');
		} catch (error) { if (live() && tokenValue.textContent === token) copyStatus.textContent = t('copy_failed'); }
	}

	function clearToken() {
		tokenValue.textContent = '';
		copyStatus.textContent = '';
		tokenModeNote.textContent = '';
		tokenModeNote.hidden = true;
	}

	function destroy() {
		if (destroyed) return;
		destroyed = true;
		lifetime.abort();
		observer?.disconnect();
		window.removeEventListener('pagehide', destroy);
		clearEditor();
		clearToken();
		services = null;
		profile = null;
		meta.textContent = '';
		grid?.destroy();
		dialog?.destroy();
		tokenDialog?.destroy();
	}
	function renderServiceOptions(credential) {
		serviceList.textContent = '';
		const selected = new Set(
			credential && Array.isArray(credential.service_ids) ? credential.service_ids.map(String) : []
		);
		const rendered = new Set();

		services.forEach((service) => {
			const serviceId = String(service.service_id || '');
			if (!serviceId) { return; }
			serviceList.appendChild(serviceOption(serviceId, String(service.label || serviceId), String(service.description || ''), selected.has(serviceId), service));
			rendered.add(serviceId);
		});

		selected.forEach((serviceId) => {
			if (rendered.has(serviceId)) { return; }
			serviceList.appendChild(serviceOption(serviceId, serviceId, t('service_unavailable_remove'), true));
		});

		if (serviceList.children.length === 0) {
			serviceList.appendChild(element('p', t('no_services')));
		}
		renderEndpointExamples();
	}

	function serviceOption(serviceId, label, description, checked, service = null) {
		const container = element('div');
		container.className = 'keyharbor-service-entry';
		const option = element('label');
		option.className = 'keyharbor-credential-checkbox';
		const checkbox = document.createElement('input');
		checkbox.type = 'checkbox';
		checkbox.value = serviceId;
		checkbox.checked = checked;
		checkbox.dataset.serviceGrant = '1';
		option.appendChild(checkbox);
		option.appendChild(element('span', label));
		container.appendChild(option);
		const hint = element('p', description || serviceId);
		hint.className = 'keyharbor-credential-hint';
		container.append(hint);
		const endpoints = service && Array.isArray(service.http_endpoints) ? service.http_endpoints : [];
		if (endpoints.length > 0) {
			const details = element('details');
			details.className = 'keyharbor-endpoint-details';
			details.open = checked;
			details.appendChild(element('summary', t('endpoint_usage')));
			endpoints.forEach((endpoint, index) => {
				const sample = element('pre');
				sample.className = 'keyharbor-endpoint-example';
				sample.dataset.serviceId = serviceId;
				sample.dataset.endpointIndex = String(index);
				details.appendChild(sample);
			});
			checkbox.addEventListener('change', () => { if (checkbox.checked) { details.open = true; } });
			container.appendChild(details);
		}
		return container;
	}

	function renderEndpointExamples() {
		serviceList.querySelectorAll('[data-endpoint-index]').forEach((sample) => {
			const service = serviceById(sample.dataset.serviceId);
			const endpoints = service && Array.isArray(service.http_endpoints) ? service.http_endpoints : [];
			const endpoint = endpoints[Number(sample.dataset.endpointIndex)];
			if (!endpoint || typeof endpoint.path !== 'string' || typeof endpoint.method !== 'string') { return; }
			const url = new URL(endpoint.path, new URL(root.dataset.serviceUrl, document.baseURI).origin);
			const lines = [endpoint.method.toUpperCase() + ' ' + url.href];
			if (fields.authenticationMode.value === 'hmac') {
				lines.push('Authorization: Bearer <KEYHARBOR_TOKEN>');
				lines.push('X-BASE3-Timestamp: <UNIX_TIMESTAMP>');
				lines.push('X-BASE3-Nonce: <NONCE>');
				lines.push('X-BASE3-Signature: <HMAC_SHA256_SIGNATURE>');
			}
			else { lines.push('Authorization: Bearer <PERSONAL_TOKEN>'); }
			if (endpoint.method !== 'GET' && endpoint.method !== 'HEAD') { lines.push('Content-Type: application/json'); }
			if (endpoint.example_json_body && typeof endpoint.example_json_body === 'object') {
				lines.push('', JSON.stringify(endpoint.example_json_body, null, 2));
			}
			sample.textContent = lines.join('\n');
		});
	}

	try {
		observer = new MutationObserver(() => { if (!root.isConnected) destroy(); });
		observer.observe(document.body, { childList: true, subtree: true });
		window.addEventListener('pagehide', destroy, { once: true });
		const gridModule = await import(new URL(root.dataset.gridUrl, document.baseURI).href);
		if (destroyed || !root.isConnected) { destroy(); return; }
		const dialogModule = await import(new URL(root.dataset.dialogUrl, document.baseURI).href);
		if (destroyed || !root.isConnected) { destroy(); return; }
		dialog = dialogModule.createStandardDialog({
			id: root.id + '_dialog', strings: strings('cs_dialog_'), size: 'large', title: t('editor_create_title'),
			content: editor, closeButtonPlugin: { label: t('close') }, statusPlugin: { renderEmpty: false }, buttons: []
		});
		tokenDialog = dialogModule.createStandardDialog({
			id: root.id + '_token', strings: strings('cs_dialog_'), size: 'medium', title: t('secret_title'), closeOnEscape: false, closeOnBackdrop: false,
			content: tokenContent, closeButtonPlugin: { enabled: false }, statusPlugin: { renderEmpty: false }, buttons: [
				{ key: 'copy', label: t('copy_token'), action: copyToken },
				{ key: 'close', label: t('stored_token'), primary: true, action: 'close' }
			]
		});
		dialog.init();
		tokenDialog.init();
		dialog.events.on('beforeClose', event => { if (pending) event.preventDefault(); });
		dialog.events.on('afterClose', clearEditor);
		tokenDialog.events.on('afterClose', clearToken);
		fields.expiresEnabled.addEventListener('change', updateExpiration);
		fields.authenticationMode.addEventListener('change', renderEndpointExamples);
		const gridStrings = strings('cs_grid_');
		const actions = {
			name: 'credentialActions',
			layoutContributions: [{ zone: 'toolbar', order: 5, render() {
				const wrapper = element('div');
				wrapper.className = 'mg-inline-buttons';
				addButton = element('button', t('create'));
				const reload = element('button', t('refresh'));
				addButton.type = reload.type = 'button';
				addButton.className = 'mg-button keyharbor-credential-add';
				addButton.disabled = pending || !services?.length;
				reload.className = 'mg-button';
				addButton.addEventListener('click', () => openEditor());
				reload.addEventListener('click', async () => {
					await grid.reload({ page: 1 });
					if (live() && !grid.getState().data.error) setStatus(t('refreshed'));
				});
				wrapper.append(gridModule.addControlIcon(addButton, 'plus-lg'), gridModule.addControlIcon(reload, 'arrow-clockwise'));
				return wrapper;
			} }, { zone: 'footerInfo', order: 30, render: () => meta }]
		};
		const adapter = new gridModule.AjaxAdapter({
			url: endpoint, method: 'POST', headers: { 'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json' }, fetchOptions: { credentials: 'same-origin', cache: 'no-store', signal: lifetime.signal },
			mapRequest(request) {
				const filters = grid.getState().filters || {};
				return { mode: 'list', page: request.page, pageSize: request.pageSize, search: request.search, sort: request.sortKey, direction: request.sortDirection, status: filters.status || '' };
			},
			mapResponse(response) {
				if (response?.ok !== true) throw responseError(response);
				if (!Array.isArray(response.credentials) || !Array.isArray(response.services) || !Number.isInteger(response.total) || response.total < 0 || !response.profile || typeof response.profile.id !== 'string') throw new Error(t('invalid_response'));
				return { rows: response.credentials, total: response.total };
			}
		});
		function cell(main, ...details) {
			const node = element('div');
			node.className = 'keyharbor-credential-cell';
			node.append(main);
			for (const detail of details) if (detail) node.append(element('small', detail));
			return node;
		}
		const sortOptions = fields => ({ sortOptions: fields.map(pair => ({ key: pair[0], label: t(pair[1]) })) });
		const selectOptions = (all, items) => [{ value: '', label: t(all) }, ...items];
		grid = new gridModule.ModularGrid(root.querySelector('[data-grid]'), {
			strings: gridStrings,
			layout: { type: 'stack', children: [{ type: 'zone', key: 'toolbar' }, { type: 'zone', key: 'filters' }, { type: 'view', key: 'main', className: 'mg-admin-table-view' }, { type: 'zone', key: 'footerInfo' }] },
			adapter, dataMode: 'server', server: { searchDebounceMs: 220, watchStateKeys: ['query', 'filters'] },
			features: { paging: false }, pageSize: 50, sort: { key: 'created_at', direction: 'desc' },
			plugins: [actions, gridModule.SearchPlugin, gridModule.FiltersPlugin, gridModule.HeaderMenuPlugin, gridModule.InfoPlugin, gridModule.ActionStatusPlugin, gridModule.ColumnVisibilityPlugin, gridModule.ResetPlugin, gridModule.RowActionsPlugin, gridModule.InfiniteScrollPlugin],
			pluginOptions: {
				search: { zone: 'toolbar', order: 10, label: t('search'), placeholder: gridStrings.searchPlaceholder },
				reset: { zone: 'toolbar', order: 20, label: gridStrings.reset, sections: ['query', 'filters', 'columns'] },
				filters: { zone: 'filters', order: 10, stateKey: 'filters', showClearButton: true, clearLabel: gridStrings.clearFilters, fields: [
					{ key: 'status', label: t('status'), type: 'select', options: selectOptions('status_all', ['active', 'expired', 'revoked'].map(key => ({ value: key, label: statusLabel(key) }))) }
				] },
				columnVisibility: { zone: '' },
				info: { zone: 'footerInfo', order: 10, displayMode: 'loaded' },
				actionStatus: { zone: 'footerInfo', order: 20, element: status },
				rowActions: {
					headerMenu: { enabled: true, items: [{ type: 'columnVisibility', label: gridStrings.columns, showReset: true, resetLabel: gridStrings.resetColumns }] },
					items: [
						{ key: 'edit', label: t('edit'), isDisabled: ({ row }) => pending || services === null || row.status === 'revoked', onClick: ({ row }) => openEditor(row) },
						{ key: 'rotate', icon: 'arrow-clockwise', label: t('rotate'), isDisabled: ({ row }) => pending || services === null || row.status !== 'active', onClick: ({ row }) => confirmAction(row, 'rotate') },
						{ key: 'revoke', icon: 'x-circle-fill', label: t('revoke'), isVisible: ({ row }) => row.status !== 'revoked', isDisabled: () => pending || services === null, onClick: ({ row }) => confirmAction(row, 'revoke') },
						{ key: 'delete', label: t('delete'), isVisible: ({ row }) => row.status === 'revoked', isDisabled: () => pending || services === null, onClick: ({ row }) => confirmAction(row, 'delete') }
					]
				},
				infiniteScroll: { threshold: 180, pageSize: 50, containerSelector: '.mg-table-scroll' }
			},
			columns: [
				{ key: 'label', label: t('column_credential'), width: 200, headerMenu: sortOptions([['label', 'label'], ['public_id', 'public_id']]), render(value, row) {
					return cell(gridModule.createCellLabel(value || t('unnamed_credential')), row.token_prefix);
				} },
				{ key: 'service_ids', label: t('column_services'), width: 180, render(value) {
					const pills = gridModule.createCellPills([]);
					for (const id of value) {
						const service = serviceById(id);
						const pill = gridModule.createCellPill(service?.label || id, { tone: service ? 'category' : 'warning' });
						if (!service) pill.title = t('service_unavailable_title');
						pills.append(pill);
					}
					return pills;
				} },
				{ key: 'auth_mode', label: t('meta_mode'), width: 150, render(value) { return gridModule.createCellPill(t(value === 'hmac' ? 'authentication_hmac' : 'authentication_bearer'), { tone: 'category' }); } },
				{ key: 'created_at', label: t('meta_created'), width: 160, render(value) { return formatDate(value); } },
				{ key: 'expires_at', label: t('meta_expiration'), width: 150, render(value) { return value ? formatDate(value) : t('permanent'); } },
				{ key: 'notification_address', label: t('meta_notifications'), width: 180, render(value) { return gridModule.createCellLabel(value || t('not_configured')); } },
				{ key: 'status', label: t('status'), width: 130, render(value) {
					const pill = gridModule.createStatusPill(statusLabel(value), value === 'revoked' ? 'denied' : value);
					if (value === 'expired') pill.title = t('rotate_expired_help');
					return pill;
				} }
			]
		});
		grid.events.on('data:after-load', event => {
			if (!live()) return;
			services = event.result.payload.services;
			profile = event.result.payload.profile;
			meta.textContent = [profile.name || profile.login || t('current_user'), profile.email].filter(Boolean).join(' | ');
		});
		grid.events.on('data:loaded', () => { if (live()) setPending(pending); });
		grid.events.on('data:error', event => {
			if (!live()) return;
			if (event.status === 401 || event.status === 403) {
				services = null;
				profile = null;
				meta.textContent = '';
				setPending(false);
				dialog.close();
				tokenDialog.close();
			}
			setStatus(event.error || t('request_failed'), true);
		});
		await grid.init();
		if (!live()) destroy();
	} catch (error) {
		if (live()) {
			setStatus(t('request_failed'), true);
			destroy();
			if (root.isConnected) root.append(status);
		} else destroy();
	}
})();
</script>
<?php endif; ?>
