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

$error = (string)$this->_['error'];
$translations = $this->_['translations'];
$serviceOnly = (bool)$this->_['serviceOnly'];
$id = uniqid('keyharbor-admin-');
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
	data-keyharbor-admin
	data-service-only="<?php echo $serviceOnly ? '1' : '0'; ?>"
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
	<h3><?php echo $e($t($serviceOnly ? 'service_page_title' : 'title')); ?></h3>
	<p><?php echo $e($t($serviceOnly ? 'service_page_lead' : 'lead')); ?></p>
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
		<template data-editor>
			<div class="keyharbor-credential-form" data-service-editor-content>
				<input type="hidden" data-service-field="credential_id">
				<fieldset>
					<legend><?php echo $e($t('general')); ?></legend>
					<label>
						<span><?php echo $e($t('service_subject')); ?></span>
						<input type="text" data-service-field="subject_id" maxlength="160" autocomplete="off" required pattern="[a-z][a-z0-9._:\-]*" placeholder="contourz" aria-describedby="<?php echo $e($id); ?>-subject-help">
					</label>
					<label>
						<span><?php echo $e($t('service_label')); ?></span>
						<input type="text" data-service-field="label" maxlength="255" autocomplete="off" required>
					</label>
					<p class="keyharbor-credential-full keyharbor-credential-hint" id="<?php echo $e($id); ?>-subject-help"><?php echo $e($t('service_subject_help')); ?></p>
					<label>
						<span><?php echo $e($t('service_notification')); ?></span>
						<input type="email" data-service-field="notification_address" maxlength="512" autocomplete="email">
					</label>
					<label>
						<span><?php echo $e($t('service_language')); ?></span>
						<input type="text" data-service-field="notification_language" maxlength="24" value="en" autocomplete="off">
					</label>
					<label class="keyharbor-credential-checkbox">
						<input type="checkbox" data-service-field="expires_enabled">
						<span><?php echo $e($t('service_set_expiration')); ?></span>
					</label>
					<label>
						<span><?php echo $e($t('service_expiration')); ?></span>
						<input type="datetime-local" data-service-field="expires_at" disabled>
					</label>
				</fieldset>
				<fieldset>
					<legend><?php echo $e($t('service_operations')); ?></legend>
					<p class="keyharbor-credential-full keyharbor-credential-hint"><?php echo $e($t('service_operations_help')); ?></p>
					<div class="keyharbor-credential-full" data-service-operations></div>
				</fieldset>
				<fieldset>
					<legend><?php echo $e($t('advanced')); ?></legend>
					<label class="keyharbor-credential-full">
						<span><?php echo $e($t('resource_constraints')); ?></span>
						<textarea data-service-field="resource_constraints" rows="8" spellcheck="false" aria-describedby="<?php echo $e($id); ?>-constraint-help"></textarea>
					</label>
					<p class="keyharbor-credential-full keyharbor-credential-hint" id="<?php echo $e($id); ?>-constraint-help"><?php echo $e($t('resource_constraints_help')); ?></p>
				</fieldset>
			</div>
		</template>
		<template data-token>
			<div class="keyharbor-app" data-service-token-content>
				<p class="keyharbor-alert keyharbor-alert-warning"><?php echo $e($t('service_token_warning')); ?></p>
				<pre class="keyharbor-token" data-service-token-value tabindex="0"></pre>
				<div class="keyharbor-copy-status" data-service-copy-status aria-live="polite"></div>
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
	const t = (key, replacements = {}) => {
		const translated = translations[key];
		if (typeof translated !== 'string' || !translated.trim()) throw new Error('Missing KeyHarbor translation: ' + key);
		return Object.entries(replacements).reduce((value, [name, replacement]) => value.split('{' + name + '}').join(String(replacement)), translated);
	};
	const strings = prefix => Object.fromEntries(Object.entries(translations).filter(([key]) => key.startsWith(prefix)).map(([key, value]) => [key.slice(prefix.length), value]));
	const endpoint = root.dataset.serviceUrl;
	const status = root.querySelector('[data-status]');
	const editor = root.querySelector('[data-editor]').content.firstElementChild.cloneNode(true);
	const tokenContent = root.querySelector('[data-token]').content.firstElementChild.cloneNode(true);
	const field = name => editor.querySelector('[data-service-field="' + name + '"]');
	const operations = editor.querySelector('[data-service-operations]');
	const tokenValue = tokenContent.querySelector('[data-service-token-value]');
	const copyStatus = tokenContent.querySelector('[data-service-copy-status]');
	const lifetime = new AbortController();
	let grid = null;
	let dialog = null;
	let tokenDialog = null;
	let observer = null;
	let services = null;
	let addButton = null;
	let pending = false;
	let destroyed = false;

	function element(tag, value = '') {
		const node = document.createElement(tag);
		node.textContent = String(value ?? '');
		return node;
	}

	function setStatus(message, error = false) {
		if (destroyed) return;
		status.dataset.error = error ? '1' : '0';
		status.textContent = message;
	}

	function setPending(value) {
		pending = value;
		if (addButton) addButton.disabled = value || services === null;
		if (!destroyed && dialog) dialog.execute('setBusy', value);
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
		field('expires_at').disabled = !field('expires_enabled').checked;
		if (field('expires_at').disabled) field('expires_at').value = '';
	}

	function clearEditor() {
		for (const control of editor.querySelectorAll('input, textarea')) {
			if (control.type === 'checkbox') control.checked = false;
			else control.value = '';
		}
		operations.replaceChildren();
	}

	function renderOperationOptions(grants) {
		operations.replaceChildren();
		let count = 0;
		for (const service of services) {
			const id = service.service_id;
			if (!id || !Array.isArray(service.operations) || !service.operations.length) continue;
			const fieldset = element('fieldset');
			fieldset.append(element('legend', service.label || id));
			if (service.description) {
				const hint = element('p', service.description);
				hint.className = 'keyharbor-credential-full keyharbor-credential-hint';
				fieldset.append(hint);
			}
			for (const operation of service.operations) {
				const label = element('label');
				label.className = 'keyharbor-credential-checkbox';
				const checkbox = element('input');
				checkbox.type = 'checkbox';
				checkbox.dataset.operationGrant = '1';
				checkbox.dataset.serviceId = id;
				checkbox.value = operation;
				checkbox.checked = Array.isArray(grants[id]) && grants[id].includes(operation);
				label.append(checkbox, element('span', operation));
				fieldset.append(label);
				count++;
			}
			operations.append(fieldset);
		}
		if (!count) operations.append(element('p', t('service_no_operations')));
	}

	function requestFromEditor() {
		if (!field('subject_id').value.trim() || !field('label').value.trim()) throw new Error(t('service_required_fields'));
		const grants = Object.create(null);
		for (const checkbox of operations.querySelectorAll('[data-operation-grant]:checked')) {
			const id = checkbox.dataset.serviceId;
			(grants[id] ||= []).push(checkbox.value);
		}
		if (!Object.keys(grants).length) throw new Error(t('service_select_operations'));
		const expiresEnabled = field('expires_enabled').checked;
		const expiresAt = expiresEnabled ? Math.floor(new Date(field('expires_at').value).getTime() / 1000) : null;
		if (expiresEnabled && (!Number.isFinite(expiresAt) || expiresAt <= 0 || !field('notification_address').value.trim())) throw new Error(t('service_invalid_expiration'));
		let constraints;
		try {
			constraints = JSON.parse(field('resource_constraints').value.trim() || '{}');
			if (!constraints || Array.isArray(constraints) || typeof constraints !== 'object') throw new Error();
		} catch (error) { throw new Error(t('resource_constraints_invalid')); }
		const creating = !field('credential_id').value;
		return {
			mode: creating ? 'create_service' : 'update_service',
			credential_id: field('credential_id').value,
			subject_id: field('subject_id').value.trim(),
			label: field('label').value.trim(),
			notification_address: field('notification_address').value.trim(),
			notification_language: field('notification_language').value.trim(),
			expires_at: expiresAt, operation_grants: grants, resource_constraints: constraints
		};
	}

	function openEditor(row = null) {
		if (pending || services === null) return;
		clearEditor();
		field('credential_id').value = row?.id || '';
		field('subject_id').value = row?.subject_id || '';
		field('subject_id').readOnly = !!row;
		field('label').value = row?.label || '';
		field('notification_address').value = row?.notification_address || '';
		field('notification_language').value = row ? (row.notification_language || '') : 'en';
		field('expires_enabled').checked = row != null && row.expires_at != null;
		updateExpiration();
		if (field('expires_enabled').checked) field('expires_at').value = toLocalDateTime(row.expires_at);
		renderOperationOptions(row?.operation_grants || {});
		const constraints = row?.resource_constraints;
		field('resource_constraints').value = JSON.stringify(constraints && !Array.isArray(constraints) && typeof constraints === 'object' ? constraints : {}, null, 2);
		openDialog(t(row ? 'edit_service_title' : 'create_service'), editor, [cancel(), {
			key: 'save', label: t('save_service'), primary: true, action: async () => {
				const payload = requestFromEditor();
				await mutate(payload, payload.mode === 'create_service' ? 'service_created' : 'service_updated');
			}
		}]);
		field('label').focus();
	}

	function confirmAction(row, mode) {
		if (pending || services === null) return;
		const title = mode === 'rotate_service' ? 'rotate_service' : mode;
		const prompt = mode === 'rotate_service' ? 'service_confirm_rotate' : (mode === 'delete' ? 'confirm_delete' : 'confirm_revoke');
		const message = mode === 'rotate_service' ? 'service_rotated' : (mode === 'delete' ? 'deleted_success' : 'revoked_success');
		openDialog(t(title), element('p', t(prompt, {
			credential: row.label || t('credential_fallback'), owner: row.owner_name || row.owner_login || t('user_fallback')
		})), [cancel(), { key: mode, label: t(title), danger: mode !== 'rotate_service', primary: mode === 'rotate_service',
			action: () => mutate({ mode, credential_id: row.id }, message)
		}]);
	}

	async function mutate(payload, message) {
		if (pending || services === null) return;
		dialog.execute('clearStatus');
		setPending(true);
		try {
			const result = await post(payload);
			if (destroyed) return;
			const issued = payload.mode === 'create_service' || payload.mode === 'rotate_service';
			const valid = payload.mode === 'delete' ? result.credential_id === payload.credential_id : (issued ? typeof result.token === 'string' && result.token.length > 0 : result.credential?.id === payload.credential_id);
			if (!valid) throw new Error(t('invalid_response'));
			setStatus(t(message));
			setPending(false);
			dialog.close();
			if (issued) {
				tokenValue.textContent = result.token;
				copyStatus.textContent = '';
				tokenDialog.open();
				tokenValue.focus();
			}
			await grid.reload({ page: 1 });
		} catch (error) {
			if (destroyed) return;
			if (error.status === 403) {
				setPending(false);
				await grid.reload({ page: 1 });
			}
			throw error;
		} finally { if (!destroyed) setPending(false); }
	}

	async function copyToken() {
		try {
			if (!navigator.clipboard || !tokenValue.textContent) throw new Error();
			await navigator.clipboard.writeText(tokenValue.textContent);
			if (!destroyed) copyStatus.textContent = t('service_token_copied');
		} catch (error) { if (!destroyed) copyStatus.textContent = t('service_token_copy_failed'); }
	}

	function clearToken() {
		tokenValue.textContent = '';
		copyStatus.textContent = '';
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
		grid?.destroy();
		dialog?.destroy();
		tokenDialog?.destroy();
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
			id: root.id + '_dialog', strings: strings('cs_dialog_'), size: 'large', title: t('create_service'),
			content: editor, closeButtonPlugin: { label: t('close') }, statusPlugin: { renderEmpty: false }, buttons: []
		});
		tokenDialog = dialogModule.createStandardDialog({
			id: root.id + '_token', strings: strings('cs_dialog_'), size: 'medium', title: t('service_token_title'),
			content: tokenContent, closeButtonPlugin: { enabled: false }, statusPlugin: { renderEmpty: false }, buttons: [
				{ key: 'copy', label: t('copy_service_token'), action: copyToken },
				{ key: 'close', label: t('close_service_token'), primary: true, action: 'close' }
			]
		});
		dialog.init();
		tokenDialog.init();
		dialog.events.on('beforeClose', event => { if (pending) event.preventDefault(); });
		dialog.events.on('afterClose', clearEditor);
		tokenDialog.events.on('afterClose', clearToken);
		field('expires_enabled').addEventListener('change', updateExpiration);
		const gridStrings = strings('cs_grid_');
		const actions = {
			name: 'credentialActions',
			layoutContributions: [{ zone: 'toolbar', order: 5, render() {
				const wrapper = element('div');
				wrapper.className = 'mg-inline-buttons';
				addButton = element('button', t('create_service'));
				const reload = element('button', t('refresh'));
				addButton.type = reload.type = 'button';
				addButton.className = 'mg-button keyharbor-credential-add';
				addButton.disabled = pending || services === null;
				reload.className = 'mg-button';
				addButton.addEventListener('click', () => openEditor());
				reload.addEventListener('click', async () => {
					await grid.reload({ page: 1 });
					if (!destroyed && !grid.getState().data.error) setStatus(t('refreshed'));
				});
				wrapper.append(gridModule.addControlIcon(addButton, 'plus-lg'), gridModule.addControlIcon(reload, 'arrow-clockwise'));
				return wrapper;
			} }]
		};
		const adapter = new gridModule.AjaxAdapter({
			url: endpoint, method: 'POST', headers: { 'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json' }, fetchOptions: { credentials: 'same-origin', cache: 'no-store', signal: lifetime.signal },
			mapRequest(request) {
				const filters = grid.getState().filters || {};
				return { mode: 'list', page: request.page, pageSize: request.pageSize, search: request.search, sort: request.sortKey, direction: request.sortDirection, status: filters.status || '' };
			},
			mapResponse(response) {
				if (response?.ok !== true) throw responseError(response);
				if (!Array.isArray(response.credentials) || !Array.isArray(response.services) || !Number.isInteger(response.total)) throw new Error(t('invalid_response'));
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
						{ key: 'edit', label: t('edit_service'), isVisible: ({ row }) => row.subject_type === 'service' && row.status !== 'revoked', onClick: ({ row }) => openEditor(row) },
						{ key: 'rotate', icon: 'arrow-clockwise', label: t('rotate_service'), isVisible: ({ row }) => row.subject_type === 'service' && row.status === 'active', onClick: ({ row }) => confirmAction(row, 'rotate_service') },
						{ key: 'revoke', icon: 'x-circle-fill', label: t('revoke'), isVisible: ({ row }) => row.status !== 'revoked', onClick: ({ row }) => confirmAction(row, 'revoke') },
						{ key: 'delete', label: t('delete'), isVisible: ({ row }) => row.status === 'revoked', onClick: ({ row }) => confirmAction(row, 'delete') }
					]
				},
				infiniteScroll: { threshold: 180, pageSize: 50, containerSelector: '.mg-table-scroll' }
			},
			columns: [
				{ key: 'label', label: t('column_credential'), width: 230, headerMenu: sortOptions([['label', 'service_label'], ['public_id', 'public_id'], ['subject_id', 'service_subject'], ['created_at', 'created']]), render(value, row) {
					return cell(gridModule.createCellLabel(value || t('unnamed_credential')), row.public_id, row.subject_type === 'service' ? t('service_kind') + ': ' + row.subject_id : '');
				} },
				{ key: 'owner_name', label: t('column_owner'), width: 250, headerMenu: sortOptions([['owner_name', 'column_owner'], ['owner_login', 'owner_login'], ['owner_user_id', 'owner_user_id'], ['notification_address', 'service_notification']]), render(value, row) {
					return cell(gridModule.createCellLabel(value || row.owner_login || row.owner_user_id || t('unknown')), [row.owner_login, t('owner_user_id') + ': ' + row.owner_user_id].filter(Boolean).join(' | '), row.subject_type === 'service' ? row.notification_address || t('no_notification_address') : '');
				} },
				{ key: 'service_ids', label: t('column_services'), width: 240, render(value) {
					const pills = gridModule.createCellPills([]);
					for (const id of value) {
						const service = serviceById(id);
						pills.append(gridModule.createCellPill(service?.label || id, { tone: service ? 'category' : 'warning' }));
					}
					return pills;
				} },
				{ key: 'expires_at', label: t('column_expiration'), width: 180, render(value) { return value ? formatDate(value) : t('permanent'); } },
				{ key: 'status', label: t('column_status'), width: 155, render(value) { return gridModule.createStatusPill(statusLabel(value), value === 'revoked' ? 'denied' : value); } }
			]
		});
		grid.events.on('data:after-load', event => {
			services = event.result.payload.services;
		});
		grid.events.on('data:loaded', () => { setPending(pending); });
		grid.events.on('data:error', event => {
			if (event.status === 401 || event.status === 403) {
				services = null;
				setPending(pending);
				if (!pending) dialog.close();
				tokenDialog.close();
			}
			setStatus(event.error || t('request_failed'), true);
		});
		await grid.init();
	} catch (error) {
		if (!destroyed) {
			setStatus(t('request_failed'), true);
			destroy();
			if (root.isConnected) root.append(status);
		}
	}
})();
</script>
<?php endif; ?>
