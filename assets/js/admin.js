(function () {
	'use strict';

	// --- Tab Navigation (Single Page with URL Hash Persistence) ---
	const tabButtons = document.querySelectorAll('.sm-tab-btn');
	const tabPanels = document.querySelectorAll('.sm-tab-panel');
	let metaScannedOnce = false;
	let pendingProfileMetaConfig = null;

	function activateTab(tabId) {
		tabButtons.forEach(function (btn) {
			const active = btn.getAttribute('data-tab') === tabId;
			btn.classList.toggle('is-active', active);
			btn.setAttribute('aria-selected', active ? 'true' : 'false');
		});
		tabPanels.forEach(function (panel) {
			panel.classList.toggle('is-active', panel.id === tabId);
		});
	}

	tabButtons.forEach(function (btn) {
		btn.addEventListener('click', function () {
			const target = btn.getAttribute('data-tab');
			activateTab(target);
			if (window.history && window.history.replaceState) {
				window.history.replaceState(null, '', '#' + target);
			}
		});
	});

	const logBox = document.getElementById('sm-log-output');
	const bar = document.getElementById('sm-progress-bar');
	const statusBanner = document.getElementById('sm-status-banner');
	const dryRunToggle = document.getElementById('sm-dry-run-toggle');
	const downloadSlot = document.getElementById('sm-download-slot');
	const inspectBtn = document.getElementById('sm-btn-inspect');
	const exportBtn = document.getElementById('sm-btn-export');
	const importBtn = document.getElementById('sm-btn-import');
	const step2Wrap = document.getElementById('sm-import-step2');
	const importFeaturesBox = document.getElementById('sm-import-features');
	const bundleSummary = document.getElementById('sm-bundle-summary');
	const zipFileInput = document.getElementById('sm-zip-file');
	const inboxSelect = document.getElementById('sm-inbox-file');
	const customMetaToggle = document.getElementById('sm-toggle-custom-meta');
	const metaScannerPanel = document.getElementById('sm-meta-scanner-panel');
	const metaAccordions = document.getElementById('sm-meta-accordions');
	const metaSearch = document.getElementById('sm-meta-search');
	const rescanMetaBtn = document.getElementById('sm-btn-rescan-meta');
	const exportFeaturesBox = document.getElementById('sm-export-features');
	const exportRolesSection = document.getElementById('sm-export-roles-section');
	const exportCptsSection = document.getElementById('sm-export-cpts-section');
	const exportCptsList = document.getElementById('sm-export-cpts-list');
	const importCptsSection = document.getElementById('sm-import-cpts-section');
	const importCptsList = document.getElementById('sm-import-cpts-list');

	let lastReportJson = null;
	let lastImportRedirects = [];
	let inspectedJobId = '';
	let isRunningJob = false;
	let cancelRequested = false;
	let activeAbortCtrl = null;
	let jobStartTs = 0;

	function extractErrorMessage(data, fallback) {
		if (data && data.data) {
			if (data.data.message) return String(data.data.message);
			if (data.data.error) return String(data.data.error);
		}
		if (data && data.message) return String(data.message);
		return fallback || 'خطای نامشخص رخ داد.';
	}

	function triggerTextDownload(filename, content, mime) {
		const blob = new Blob([content], { type: mime || 'text/plain;charset=utf-8' });
		const url = URL.createObjectURL(blob);
		const a = document.createElement('a');
		a.href = url;
		a.download = filename;
		document.body.appendChild(a);
		a.click();
		document.body.removeChild(a);
		setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
	}

	window.addEventListener('beforeunload', function (e) {
		if (isRunningJob) {
			e.preventDefault();
			e.returnValue = 'عملیات مهاجرت در حال اجراست. آیا مطمئن هستید که می‌خواهید صفحه را ببندید؟';
		}
	});

	function redactSensitiveData(val, depth) {
		if ((depth || 0) > 12 || val === null || typeof val !== 'object') return val;
		if (Array.isArray(val)) {
			return val.map(function (item) { return redactSensitiveData(item, (depth || 0) + 1); });
		}
		const out = {};
		Object.keys(val).forEach(function (k) {
			if (k === 'shared_secret' || k === 'encryption_passphrase' || k === 'import_passphrase') {
				out[k] = val[k] ? '[REDACTED]' : '';
			} else {
				out[k] = redactSensitiveData(val[k], (depth || 0) + 1);
			}
		});
		return out;
	}

	function looksLikeAuditPayload(obj) {
		if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
		if ('shared_secret' in obj || (obj.settings && typeof obj.settings === 'object' && ('shared_secret' in obj.settings || 'has_secret' in obj.settings))) {
			return false;
		}
		return !!(obj.manifest || obj.stats || obj.checklist || typeof obj.integrity_score === 'number' || obj.counts || obj.rolled_back || obj.deleted);
	}

	function setLog(obj, isAuditReport) {
		if (!logBox) return;
		if (typeof obj === 'object' && obj !== null) {
			const safeObj = redactSensitiveData(obj, 0);
			if (isAuditReport === true || (isAuditReport !== false && looksLikeAuditPayload(safeObj))) {
				lastReportJson = safeObj;
			}
			logBox.textContent = JSON.stringify(safeObj, null, 2);
			return;
		}
		logBox.textContent = typeof obj === 'string' ? obj : String(obj);
	}

	function setProgress(pct) {
		if (bar) bar.style.width = pct + '%';
	}

	function hideBanner() {
		if (statusBanner) {
			statusBanner.style.display = 'none';
			statusBanner.innerHTML = '';
			statusBanner.className = 'sm-banner';
		}
	}

	function showBanner(type, message, actionBtnText, onAction) {
		if (!statusBanner) return;
		statusBanner.className = 'sm-banner is-' + type;
		statusBanner.innerHTML = '';
		const msgEl = document.createElement('div');
		msgEl.textContent = message;
		statusBanner.appendChild(msgEl);
		if (actionBtnText && typeof onAction === 'function') {
			const btn = document.createElement('button');
			btn.type = 'button';
			btn.className = 'sm-btn sm-btn-success sm-btn-sm';
			btn.textContent = actionBtnText;
			btn.addEventListener('click', onAction);
			statusBanner.appendChild(btn);
		}
		statusBanner.style.display = 'flex';
		showToast(type, message);
	}

	const toastStack = document.getElementById('sm-toast-stack');
	function showToast(type, message) {
		if (!toastStack || !message) return;
		const toast = document.createElement('div');
		toast.className = 'sm-toast is-' + (type || 'success');
		const txt = document.createElement('span');
		txt.className = 'sm-toast-msg';
		txt.textContent = String(message);
		const closeBtn = document.createElement('button');
		closeBtn.type = 'button';
		closeBtn.className = 'sm-toast-close';
		closeBtn.setAttribute('aria-label', 'بستن');
		closeBtn.textContent = '×';
		closeBtn.addEventListener('click', function () {
			if (toast.parentNode) toast.parentNode.removeChild(toast);
		});
		toast.appendChild(txt);
		toast.appendChild(closeBtn);
		toastStack.appendChild(toast);
		while (toastStack.children.length > 4) {
			toastStack.removeChild(toastStack.firstChild);
		}
		setTimeout(function () {
			toast.classList.add('is-leaving');
			setTimeout(function () {
				if (toast.parentNode) toast.parentNode.removeChild(toast);
			}, 220);
		}, type === 'error' ? 7500 : 4800);
	}

	async function withButtonBusy(btn, busyText, fn) {
		if (!btn) return fn();
		if (btn.disabled) return;
		const origNodes = Array.from(btn.childNodes);
		btn.disabled = true;
		btn.classList.add('is-loading');
		btn.textContent = busyText;
		try {
			return await fn();
		} finally {
			btn.disabled = false;
			btn.classList.remove('is-loading');
			btn.textContent = '';
			origNodes.forEach(function (node) {
				btn.appendChild(node);
			});
		}
	}

	async function copyTextSafe(text) {
		if (!text) return false;
		try {
			if (navigator.clipboard && navigator.clipboard.writeText) {
				await navigator.clipboard.writeText(text);
				return true;
			}
		} catch (e) {}
		try {
			const ta = document.createElement('textarea');
			ta.value = text;
			ta.style.position = 'fixed';
			ta.style.opacity = '0';
			document.body.appendChild(ta);
			ta.select();
			const ok = document.execCommand('copy');
			document.body.removeChild(ta);
			return !!ok;
		} catch (e) {
			return false;
		}
	}

	function syncImportButtonLabel() {
		if (!importBtn || !dryRunToggle) return;
		importBtn.textContent = dryRunToggle.checked
			? 'گام دوم — اجرای شبیه‌سازی آزمایشی (Dry-Run بدون تغییر دیتابیس)'
			: 'گام دوم — اجرای درون‌ریزی واقعی در دیتابیس';
	}
	if (dryRunToggle) {
		dryRunToggle.addEventListener('change', syncImportButtonLabel);
		syncImportButtonLabel();
	}

	function setBusy(busy) {
		isRunningJob = !!busy;
		if (busy) {
			cancelRequested = false;
			jobStartTs = Date.now();
		}
		const cln = document.getElementById('sm-btn-cleanup');
		const cnl = document.getElementById('sm-btn-cancel');
		const sdb = document.getElementById('sm-btn-scan-diff');
		const sad = document.getElementById('sm-btn-sync-all-diff');
		[exportBtn, inspectBtn, importBtn, rescanMetaBtn, cln, sdb, sad, document.getElementById('sm-wiz-prev'), document.getElementById('sm-wiz-next')].forEach(function (b) {
			if (b) b.disabled = !!busy;
		});
		document.querySelectorAll('.sm-wiz-step, .sm-diff-accordion button').forEach(function (b) {
			if (busy) {
				if (!b.disabled) {
					b.setAttribute('data-sm-busy-disabled', '1');
					b.disabled = true;
				}
			} else if (b.getAttribute('data-sm-busy-disabled') === '1') {
				b.removeAttribute('data-sm-busy-disabled');
				b.disabled = false;
			}
		});
		if (cnl) cnl.style.display = busy ? 'inline-block' : 'none';
	}

	function resetInspection() {
		inspectedJobId = '';
		if (step2Wrap) step2Wrap.style.display = 'none';
		if (importCptsSection) importCptsSection.style.display = 'none';
	}

	if (zipFileInput) {
		zipFileInput.addEventListener('change', function () {
			if (zipFileInput.value && inboxSelect) inboxSelect.value = '';
			pendingExportBridge = null;
			resetInspection();
		});
	}
	if (inboxSelect) {
		inboxSelect.addEventListener('change', function () {
			if (inboxSelect.value && zipFileInput) zipFileInput.value = '';
			pendingExportBridge = null;
			resetInspection();
		});
	}

	let pendingExportBridge = null;

	async function postAjax(fd, maxRetries, isJob) {
		const retries = typeof maxRetries === 'number' ? maxRetries : 2;
		const trackJob = !!isJob;
		let lastErr = null;
		for (let attempt = 0; attempt <= retries; attempt++) {
			try {
				if (trackJob && cancelRequested) throw new Error('عملیات توسط کاربر متوقف شد.');
				let ctrl = null;
				if (trackJob && typeof AbortController !== 'undefined') {
					ctrl = new AbortController();
					activeAbortCtrl = ctrl;
				}
				const res = await fetch(SM_Ajax.ajax_url, { method: 'POST', body: fd, signal: ctrl ? ctrl.signal : undefined });
				if ([502, 503, 504, 429].indexOf(res.status) !== -1 && attempt < retries) {
					await new Promise(function (r) { setTimeout(r, 1200 * (attempt + 1)); });
					continue;
				}
				const text = await res.text();
				try {
					return JSON.parse(text);
				} catch (e) {
					const pErr = new Error('پاسخ غیرمعتبر از سرور (HTTP ' + res.status + '): ' + text.slice(0, 300));
					pErr.noRetry = true;
					throw pErr;
				}
			} catch (err) {
				lastErr = err;
				if ((trackJob && cancelRequested) || (err && (err.name === 'AbortError' || err.noRetry))) {
					throw err;
				}
				if (attempt < retries) {
					await new Promise(function (r) { setTimeout(r, 1200 * (attempt + 1)); });
					continue;
				}
				throw lastErr;
			}
		}
	}

	// --- Live Reactive Sync Between Export Features & Meta Accordions ---
	function getSelectedExportFeatures() {
		const map = {};
		if (!exportFeaturesBox) return map;
		exportFeaturesBox.querySelectorAll('input[name="export_features[]"]').forEach(function (cb) {
			map[cb.value] = cb.checked;
		});
		return map;
	}

	function isWalletKey(key) {
		const k = key.toLowerCase();
		return k.indexOf('wallet') !== -1 || k === '_yith_funds';
	}

	function isSeoKey(key) {
		const k = key.toLowerCase();
		return k.indexOf('_yoast_wpseo_') === 0 || k.indexOf('rank_math_') === 0 || k.indexOf('_aioseo_') === 0 || k.indexOf('_seopress_') === 0;
	}

	function isGatewayOrTrackingKey(key) {
		const k = key.toLowerCase();
		return /(_transaction_id|authority|refid|_ref_id|salereferenceid|rrn|traceno|tracking|barcode|zarinpal|mellat|saman|pasargad|parsian|zibal|idpay|payping|nextpay|snapppay|digipay|tara|_stripe_|_paypal_|_sep_|^sep_|behpardakht_|sadad_|novin_|payir_|vandar_|sizpay_|asanpardakht_|_woo_wallet_|_wc_shipment_tracking_|_persian_post_barcode|_tapin_barcode|_podro_tracking_code|_pws_|persian_woocommerce_shipping)/.test(k);
	}

	function updateSectionSelectedBadge(detailsEl) {
		const selBadge = detailsEl.querySelector('.sm-badge-sel');
		if (!selBadge) return;
		const checkedCount = detailsEl.querySelectorAll('input[type="checkbox"]:checked:not(:disabled)').length;
		selBadge.textContent = checkedCount + ' انتخاب‌شده';
		selBadge.style.display = checkedCount > 0 ? 'inline-block' : 'none';
	}

	function getSelectedExportCpts() {
		const map = {};
		if (!exportCptsList) return map;
		exportCptsList.querySelectorAll('input[name="export_cpts[]"]').forEach(function (cb) {
			map[cb.value] = cb.checked;
		});
		return map;
	}

	function syncMetaAccordionsWithFeatures() {
		const feat = getSelectedExportFeatures();
		const selectedCpts = getSelectedExportCpts();

		// Hide/show roles section if users feature is unchecked
		if (exportRolesSection) {
			exportRolesSection.style.display = feat.users ? 'block' : 'none';
		}

		// Hide/show CPT selection section if custom_post_types feature is unchecked
		if (exportCptsSection) {
			exportCptsSection.style.display = feat.custom_post_types ? 'block' : 'none';
		}

		if (!metaAccordions) return;
		const sectionFeatureMap = {
			user: !!feat.users,
			product: !!feat.products,
			post: !!feat.posts,
			page: !!feat.pages,
			order: !!feat.orders,
			term: !!(feat.taxonomies || feat.custom_post_types)
		};

		metaAccordions.querySelectorAll('.sm-accordion').forEach(function (acc) {
			const secId = acc.getAttribute('data-section') || '';
			const isCpt = secId.indexOf('cpt_') === 0;
			const cptSlug = acc.getAttribute('data-cpt-slug') || secId.replace(/^cpt_/, '');
			const enabled = isCpt
				? (!!feat.custom_post_types && (cptSlug in selectedCpts ? !!selectedCpts[cptSlug] : true))
				: (secId in sectionFeatureMap ? sectionFeatureMap[secId] : true);

			if (!enabled) {
				acc.style.display = 'none';
				acc.open = false;
				// Immediately uncheck all custom checkboxes in this disabled section!
				acc.querySelectorAll('input[type="checkbox"]:not(:disabled)').forEach(function (cb) {
					cb.checked = false;
				});
				updateSectionSelectedBadge(acc);
				return;
			}

			acc.style.display = 'block';

			// Sub-feature reactive filtering inside visible accordions (wallet, seo_meta, gateway_tracking_meta)
			acc.querySelectorAll('[data-meta-key]').forEach(function (lbl) {
				const key = lbl.getAttribute('data-meta-key') || '';
				const cb = lbl.querySelector('input[type="checkbox"]');
				let hiddenBySubFeature = false;

				if (!feat.wallet && isWalletKey(key)) hiddenBySubFeature = true;
				if (!feat.seo_meta && isSeoKey(key)) hiddenBySubFeature = true;
				if (secId === 'order' && !feat.gateway_tracking_meta && isGatewayOrTrackingKey(key)) hiddenBySubFeature = true;

				lbl.setAttribute('data-sub-hidden', hiddenBySubFeature ? '1' : '0');
				if (hiddenBySubFeature) {
					lbl.style.display = 'none';
					if (cb && !cb.disabled) cb.checked = false;
				} else {
					const q = metaSearch ? metaSearch.value.trim().toLowerCase() : '';
					lbl.style.display = (!q || key.indexOf(q) !== -1) ? 'flex' : 'none';
				}
			});
			updateSectionSelectedBadge(acc);
		});
	}

	if (exportFeaturesBox) {
		exportFeaturesBox.addEventListener('change', syncMetaAccordionsWithFeatures);
	}
	if (exportCptsList) {
		exportCptsList.addEventListener('change', syncMetaAccordionsWithFeatures);
	}

	// Toggle Switch: Open/Close Advanced Custom Meta Scanner Panel
	if (customMetaToggle && metaScannerPanel) {
		customMetaToggle.addEventListener('change', function () {
			const on = customMetaToggle.checked;
			metaScannerPanel.style.display = on ? 'block' : 'none';
			if (on) {
				if (!metaScannedOnce) {
					scanMetaKeys();
				} else {
					syncMetaAccordionsWithFeatures();
				}
			}
		});
	}

	function renderMetaAccordions(sections) {
		if (!metaAccordions) return;
		metaAccordions.innerHTML = '';
		if (!sections || !sections.length) {
			metaAccordions.innerHTML = '<p style="margin:0;font-size:12.5px;color:#64748b;">کلید متای سفارشی در دیتابیس یافت نشد.</p>';
			return;
		}

		sections.forEach(function (sec) {
			const items = sec.items || [];
			const customItems = items.filter(function (it) { return !it.is_core; });

			const details = document.createElement('details');
			details.className = 'sm-accordion';
			details.setAttribute('data-section', sec.id);
			if (sec.cpt_slug) {
				details.setAttribute('data-cpt-slug', sec.cpt_slug);
			}

			const summary = document.createElement('summary');
			const titleSpan = document.createElement('span');
			titleSpan.textContent = sec.title;

			const badgesWrap = document.createElement('span');
			badgesWrap.style.display = 'flex';
			badgesWrap.style.gap = '6px';
			badgesWrap.style.alignItems = 'center';

			const selBadge = document.createElement('span');
			selBadge.className = 'sm-badge sm-badge-sel';
			selBadge.style.display = 'none';

			const countBadge = document.createElement('span');
			countBadge.className = 'sm-badge';
			countBadge.textContent = customItems.length + ' سفارشی / ' + items.length + ' کل';

			badgesWrap.appendChild(selBadge);
			badgesWrap.appendChild(countBadge);
			summary.appendChild(titleSpan);
			summary.appendChild(badgesWrap);
			details.appendChild(summary);

			const body = document.createElement('div');
			body.className = 'sm-accordion-body';

			if (customItems.length > 0) {
				const actions = document.createElement('div');
				actions.className = 'sm-accordion-actions';
				const btnAll = document.createElement('button');
				btnAll.type = 'button';
				btnAll.className = 'sm-btn sm-btn-secondary sm-btn-sm';
				btnAll.textContent = 'انتخاب همه سفارشی‌ها';
				btnAll.addEventListener('click', function () {
					body.querySelectorAll('[data-meta-key]').forEach(function (lbl) {
						if (lbl.getAttribute('data-sub-hidden') === '1') return;
						const cb = lbl.querySelector('input[type="checkbox"]:not(:disabled)');
						if (cb) cb.checked = true;
					});
					updateSectionSelectedBadge(details);
				});
				const btnNone = document.createElement('button');
				btnNone.type = 'button';
				btnNone.className = 'sm-btn sm-btn-secondary sm-btn-sm';
				btnNone.textContent = 'لغو همه';
				btnNone.addEventListener('click', function () {
					body.querySelectorAll('input[type="checkbox"]:not(:disabled)').forEach(function (cb) { cb.checked = false; });
					updateSectionSelectedBadge(details);
				});
				actions.appendChild(btnAll);
				actions.appendChild(btnNone);
				body.appendChild(actions);
			}

			const grid = document.createElement('div');
			grid.className = 'sm-meta-grid';

			if (items.length === 0) {
				const emptyP = document.createElement('p');
				emptyP.style.margin = '0';
				emptyP.style.fontSize = '12px';
				emptyP.style.color = '#64748b';
				emptyP.textContent = 'متادیتایی در این بخش ثبت نشده است.';
				body.appendChild(emptyP);
			} else {
				items.forEach(function (it) {
					const lbl = document.createElement('label');
					lbl.className = 'sm-checkbox' + (it.is_core ? ' is-locked' : '');
					lbl.setAttribute('data-meta-key', it.key.toLowerCase());

					const cb = document.createElement('input');
					cb.type = 'checkbox';
					if (it.is_core) {
						cb.checked = true;
						cb.disabled = true;
					} else {
						cb.name = sec.field_name;
						cb.value = it.key;
						cb.addEventListener('change', function () {
							updateSectionSelectedBadge(details);
						});
					}

					const code = document.createElement('code');
					code.textContent = it.key;

					const metaInfo = document.createElement('span');
					metaInfo.className = 'sm-badge' + (it.is_core ? ' sm-badge-core' : '');
					metaInfo.textContent = it.is_core ? 'خودکار (' + it.count + ')' : it.count + ' رکورد';

					lbl.appendChild(cb);
					lbl.appendChild(code);
					lbl.appendChild(metaInfo);
					grid.appendChild(lbl);
				});
				body.appendChild(grid);
			}

			details.appendChild(body);
			metaAccordions.appendChild(details);
		});

		// Immediately apply current export feature selection!
		syncMetaAccordionsWithFeatures();
		if (pendingProfileMetaConfig) {
			applyCustomMetaSelections(pendingProfileMetaConfig);
			pendingProfileMetaConfig = null;
		}
	}

	function applyCustomMetaSelections(cfg) {
		if (!cfg || !metaAccordions) return;
		const singleMaps = {
			custom_user_meta: 'input[name="custom_user_meta[]"]',
			custom_product_meta: 'input[name="custom_product_meta[]"]',
			custom_post_meta: 'input[name="custom_post_meta[]"]',
			custom_order_meta: 'input[name="custom_order_meta[]"]',
			custom_term_meta: 'input[name="custom_term_meta[]"]'
		};
		Object.keys(singleMaps).forEach(function (cfgKey) {
			const list = Array.isArray(cfg[cfgKey]) ? cfg[cfgKey] : [];
			metaAccordions.querySelectorAll(singleMaps[cfgKey]).forEach(function (cb) {
				cb.checked = list.indexOf(cb.value) !== -1;
			});
		});
		const cptMap = (cfg.custom_cpt_meta && typeof cfg.custom_cpt_meta === 'object') ? cfg.custom_cpt_meta : {};
		metaAccordions.querySelectorAll('input[name^="custom_cpt_meta["]').forEach(function (cb) {
			const m = cb.name.match(/^custom_cpt_meta\[([^\]]+)\]\[\]$/);
			const slug = m ? m[1] : '';
			const list = (slug && Array.isArray(cptMap[slug])) ? cptMap[slug] : [];
			cb.checked = list.indexOf(cb.value) !== -1;
		});
		metaAccordions.querySelectorAll('.sm-accordion').forEach(function (acc) {
			updateSectionSelectedBadge(acc);
		});
	}

	async function scanMetaKeys() {
		if (!metaAccordions) return;
		metaAccordions.innerHTML = '<p style="margin:0;font-size:12.5px;color:#2563eb;">در حال اسکن خودکار کلیدهای متا در تمام جداول وردپرس و ووکامرس...</p>';
		try {
			const fd = new FormData();
			fd.append('action', 'sm_scan_meta_keys');
			fd.append('nonce', SM_Ajax.nonce);
			const data = await postAjax(fd);
			if (data && data.success && data.data && data.data.sections) {
				metaScannedOnce = true;
				renderMetaAccordions(data.data.sections);
			} else {
				metaAccordions.innerHTML = '<p style="margin:0;font-size:12.5px;color:#dc2626;">اسکن متادیتا با خطا مواجه شد.</p>';
			}
		} catch (err) {
			metaAccordions.innerHTML = '';
			const errP = document.createElement('p');
			errP.style.cssText = 'margin:0;font-size:12.5px;color:#dc2626;';
			errP.textContent = 'خطا در اسکن متادیتا: ' + (err && err.message ? err.message : 'خطای نامشخص');
			metaAccordions.appendChild(errP);
		}
	}

	if (metaSearch && metaAccordions) {
		metaSearch.addEventListener('input', function () {
			const q = metaSearch.value.trim().toLowerCase();
			metaAccordions.querySelectorAll('.sm-accordion').forEach(function (acc) {
				if (acc.style.display === 'none') return;
				let anyMatch = false;
				acc.querySelectorAll('[data-meta-key]').forEach(function (lbl) {
					if (lbl.getAttribute('data-sub-hidden') === '1') {
						lbl.style.display = 'none';
						return;
					}
					const match = !q || lbl.getAttribute('data-meta-key').indexOf(q) !== -1;
					lbl.style.display = match ? 'flex' : 'none';
					if (match) anyMatch = true;
				});
				if (q) {
					acc.open = anyMatch;
				}
			});
		});
	}

	if (rescanMetaBtn) {
		rescanMetaBtn.addEventListener('click', scanMetaKeys);
	}

	const initialHash = (window.location.hash || '').replace('#', '');
	const initialHashEl = initialHash ? document.getElementById(initialHash) : null;
	if (initialHashEl && initialHashEl.classList && initialHashEl.classList.contains('sm-tab-panel')) {
		activateTab(initialHash);
	}

	document.querySelectorAll('.sm-toggle-all').forEach(function (btn) {
		btn.addEventListener('click', function () {
			const targetSel = btn.getAttribute('data-target');
			const target = document.querySelector(targetSel);
			const checked = btn.getAttribute('data-state') === '1';
			if (!target) return;
			target.querySelectorAll('input[type="checkbox"]:not(:disabled)').forEach(function (cb) {
				cb.checked = checked;
			});
			if (targetSel === '#sm-export-features' || targetSel === '#sm-export-cpts-list') {
				if (targetSel === '#sm-export-features') {
					document.querySelectorAll('.sm-preset-btn').forEach(function (b) { b.classList.remove('is-active'); });
					syncWizardStep2Notes();
				}
				syncMetaAccordionsWithFeatures();
			} else if (targetSel === '#sm-import-features' && importFeaturesBox) {
				importFeaturesBox.dispatchEvent(new Event('change'));
			}
		});
	});

	const exportForm = document.getElementById('sm-export-form');
	if (exportForm) {
		exportForm.addEventListener('submit', async function (e) {
			e.preventDefault();
			if (typeof validateWizardStep === 'function' && !validateWizardStep(4)) {
				return;
			}
			if (!exportForm.querySelector('input[name="export_features[]"]:checked')) {
				showBanner('error', 'لطفاً حداقل یک بخش را برای استخراج انتخاب کنید.');
				return;
			}
			if (downloadSlot) downloadSlot.innerHTML = '';
			setBusy(true);
			let phase = 'init';
			let jobId = '';
			setProgress(5);
			try {
				while (phase) {
					setLog('در حال اجرای مرحله استخراج: ' + phase + ' ...');
					const fd = (phase === 'init') ? new FormData(exportForm) : new FormData();
					fd.append('action', 'sm_export_step');
					fd.append('nonce', SM_Ajax.nonce);
					fd.append('phase', phase);
					if (jobId) fd.append('job_id', jobId);

					const data = await postAjax(fd, 2, true);
					if (!data || !data.success) {
						setProgress(0);
						const errMsg = extractErrorMessage(data, 'خطای نامشخص در استخراج.');
						showBanner('error', errMsg);
						setLog(data || errMsg, false);
						return;
					}
					const payload = data.data || {};
					jobId = payload.job_id || jobId;
					setProgress(payload.progress || 50);

					if (payload.done) {
						setLog(payload, true);
						const c = (payload.manifest && payload.manifest.counts) ? payload.manifest.counts : {};
						const secFlags = (payload.encrypted ? ' [رمزنگاری AES-256]' : '') + (payload.anonymized ? ' [ناشناس‌سازی PII]' : '');
						showBanner('success', 'استخراج با موفقیت انجام شد' + secFlags + ': ' + (c.users || 0) + ' کاربر، ' + (c.products || 0) + ' محصول، ' + (c.posts || 0) + ' نوشته، ' + (c.pages || 0) + ' برگه، ' + (c.custom_posts || 0) + ' پست‌تایپ سفارشی (' + (c.cpt_taxonomies || 0) + ' ترم)، ' + (c.orders || 0) + ' سفارش، ' + (c.nav_menus || 0) + ' فهرست و ' + (c.media || 0) + ' رسانه اصلی.');
						if (payload.download_url && downloadSlot) {
							const slotWrap = document.createElement('div');
							slotWrap.className = 'sm-btn-group';
							slotWrap.style.alignItems = 'center';
							const a = document.createElement('a');
							a.href = payload.download_url;
							a.className = 'sm-btn sm-btn-success';
							a.style.display = 'inline-block';
							a.style.textDecoration = 'none';
							a.textContent = 'دانلود فایل ZIP خروجی (' + (payload.zip_filename || 'export.zip') + ')';
							slotWrap.appendChild(a);
							if (payload.job_id && payload.zip_filename) {
								const btnSend = document.createElement('button');
								btnSend.type = 'button';
								btnSend.className = 'sm-btn sm-btn-secondary';
								btnSend.textContent = 'ارسال به سایت مقصد';
								btnSend.addEventListener('click', function () {
									openSendBackupModal({
										scope: 'export',
										job: payload.job_id,
										file: payload.zip_filename,
										size_mb: ''
									});
								});
								slotWrap.appendChild(btnSend);
							}
							downloadSlot.appendChild(slotWrap);
						}
						loadArchives();
						loadHistory();
						return;
					}
					phase = payload.next_phase || '';
				}
			} catch (err) {
				setProgress(0);
				const eMsg = 'خطا در استخراج: ' + (err && err.message ? err.message : 'خطای نامشخص');
				showBanner('error', eMsg);
				setLog(eMsg, false);
			} finally {
				setBusy(false);
			}
		});
	}

	const importForm = document.getElementById('sm-import-form');
	const importRedirectsBox = document.getElementById('sm-import-redirects-box');
	const importRedirectsLabel = document.getElementById('sm-import-redirects-label');

	async function runZipInspection(extraFields) {
		if (!importForm) return;
		if (extraFields && extraFields.export_job && extraFields.export_file) {
			pendingExportBridge = { export_job: String(extraFields.export_job), export_file: String(extraFields.export_file) };
		}
		const bridgeFields = (extraFields && typeof extraFields === 'object') ? extraFields : pendingExportBridge;
		setBusy(true);
		setProgress(15);
		setLog('در حال بررسی امنیتی ZIP، تطابق SHA-256 و استخراج فهرست قابلیت‌های موجود در بکاپ...');
		try {
			const fd = new FormData(importForm);
			fd.append('action', 'sm_inspect_zip');
			fd.append('nonce', SM_Ajax.nonce);
			if (bridgeFields && typeof bridgeFields === 'object') {
				Object.keys(bridgeFields).forEach(function (k) {
					fd.set(k, String(bridgeFields[k]));
				});
			}

			const data = await postAjax(fd, 1, true);
			if (!data || !data.success) {
				setProgress(0);
				const errMsg = extractErrorMessage(data, 'بررسی فایل بکاپ ناموفق بود.');
				showBanner('error', errMsg);
				setLog(data || errMsg, false);
				if (data && data.data && data.data.encrypted) {
					const impPass = document.getElementById('sm-import-passphrase');
					if (impPass) impPass.focus();
				}
				return;
			}
			pendingExportBridge = null;
			const info = data.data;
			inspectedJobId = info.job_id || '';
			setProgress(30);
			setLog(info, true);

			if (bundleSummary) {
				const encTag = info.encrypted ? ' [رمزگشایی AES-256 انجام شد]' : '';
				const anonTag = info.anonymized ? ' [ناشناس‌سازی‌شده]' : '';
				bundleSummary.textContent = 'بکاپ تأیید شد (' + (info.source_site || 'سایت مبدا') + ' — ' + (info.generated || '') + ')' + encTag + anonTag + '. قابلیت‌های دلخواه برای درون‌ریزی را تیک بزنید:';
			}
			if (importFeaturesBox) {
				importFeaturesBox.innerHTML = '';
				(info.checklist || []).forEach(function (item) {
					const lbl = document.createElement('label');
					lbl.className = 'sm-checkbox' + (item.available ? '' : ' is-locked');
					const cb = document.createElement('input');
					cb.type = 'checkbox';
					cb.name = 'import_features[]';
					cb.value = item.key;
					cb.checked = !!item.default;
					cb.disabled = !item.available;
					lbl.appendChild(cb);
					const text = item.label + (item.count !== null && item.count !== undefined ? ' (' + item.count + ')' : '');
					lbl.appendChild(document.createTextNode(' ' + text));
					importFeaturesBox.appendChild(lbl);
				});
			}
			if (importCptsSection && importCptsList) {
				importCptsList.innerHTML = '';
				const cpts = info.cpt_list || [];
				if (cpts.length > 0) {
					const marker = document.createElement('input');
					marker.type = 'hidden';
					marker.name = 'has_import_cpts';
					marker.value = '1';
					importCptsList.appendChild(marker);
					cpts.forEach(function (cpt) {
						const lbl = document.createElement('label');
						lbl.className = 'sm-checkbox';
						const cb = document.createElement('input');
						cb.type = 'checkbox';
						cb.name = 'import_cpts[]';
						cb.value = cpt.slug;
						cb.checked = ((cpt.post_count || 0) > 0 || ((cpt.taxonomies || []).length > 0));
						lbl.appendChild(cb);
						const taxList = (cpt.taxonomies || []).map(function (t) { return t.slug; }).join(', ');
						const txt = ' ' + (cpt.label || cpt.slug) + ' (' + cpt.slug + ' — ' + (cpt.post_count || 0) + ' رکورد' + (taxList ? ' | تاکسونومی‌ها: ' + taxList : '') + ')';
						lbl.appendChild(document.createTextNode(txt));
						importCptsList.appendChild(lbl);
					});
					importCptsSection.style.display = 'block';
				} else {
					importCptsSection.style.display = 'none';
				}
				const syncImportCpts = function () {
					const cptFeatCb = importFeaturesBox ? importFeaturesBox.querySelector('input[value="custom_post_types"]') : null;
					if (cptFeatCb && cpts.length > 0) {
						importCptsSection.style.display = cptFeatCb.checked ? 'block' : 'none';
					}
				};
				if (importFeaturesBox) {
					importFeaturesBox.onchange = syncImportCpts;
					syncImportCpts();
				}
			}
			if (importRedirectsBox) importRedirectsBox.style.display = 'none';
			if (step2Wrap) {
				step2Wrap.style.display = 'block';
			}
			loadArchives();
			showBanner('success', 'فایل بکاپ با موفقیت بررسی و تأیید شد. اکنون قابلیت‌های موردنظر را انتخاب کرده و گام دوم را اجرا کنید.');
		} catch (err) {
			setProgress(0);
			showBanner('error', 'خطا در بررسی بکاپ: ' + (err && err.message ? err.message : 'خطای نامشخص'));
			setLog('خطا در بررسی بکاپ: ' + (err && err.message ? err.message : ''), false);
		} finally {
			setBusy(false);
		}
	}

	if (inspectBtn && importForm) {
		inspectBtn.addEventListener('click', function () {
			runZipInspection();
		});
	}

	if (importForm) {
		importForm.addEventListener('submit', async function (e) {
			e.preventDefault();
			if (!inspectedJobId) {
				showBanner('error', 'لطفاً ابتدا دکمه «بررسی بکاپ و نمایش چک‌لیست درون‌ریزی» را بزنید.');
				setLog('لطفاً ابتدا دکمه «بررسی بکاپ و نمایش چک‌لیست درون‌ریزی» را بزنید.', false);
				return;
			}
			hideBanner();
			setBusy(true);
			let phase = 'extract';
			let offset = 0;
			let jobId = inspectedJobId;
			setProgress(10);
			try {
				while (phase) {
					setLog('در حال اجرای مرحله درون‌ریزی: ' + phase + ' (آفست: ' + offset + ') ...', false);
					const fd = (phase === 'extract') ? new FormData(importForm) : new FormData();
					fd.delete('sm_zip');
					fd.delete('import_passphrase');
					fd.delete('encryption_passphrase');
					fd.append('action', 'sm_import_step');
					fd.append('nonce', SM_Ajax.nonce);
					fd.append('phase', phase);
					fd.append('offset', String(offset));
					fd.append('job_id', jobId);

					const data = await postAjax(fd, 2, true);
					if (!data || !data.success) {
						setProgress(0);
						const errMsg = extractErrorMessage(data, 'خطا در اجرای درون‌ریزی.');
						showBanner('error', errMsg);
						setLog(data || errMsg, false);
						return;
					}
					const payload = data.data || {};
					jobId = payload.job_id || jobId;
					setProgress(payload.progress || 50);
					if (typeof payload.total === 'number' && payload.total > 0 && !payload.done) {
						const elapsedSec = Math.max(1, Math.round((Date.now() - jobStartTs) / 1000));
						setLog('در حال اجرای مرحله ' + phase + ': ' + (payload.processed || 0) + ' از ' + payload.total + ' رکورد (' + (payload.progress || 50) + '٪ — زمان سپری‌شده: ' + elapsedSec + ' ثانیه) ...', false);
					}

					if (payload.done) {
						setLog(payload, true);
						const st = payload.stats || {};
						const cptSt = st.custom_posts || {};
						if (payload.dry_run) {
							// Keep inspectedJobId and Step 2 open so the user can immediately launch the real import!
							const summaryTxt = 'توجه: این اجرا فقط شبیه‌سازی آزمایشی (Dry-Run) بود و هنوز هیچ تغییری در دیتابیس ثبت نشده است! موارد آماده ثبت: '
								+ ((st.users && st.users.created) || 0) + ' کاربر، '
								+ ((st.products && st.products.created) || 0) + ' محصول، '
								+ ((st.posts && st.posts.created) || 0) + ' نوشته، ' + ((st.pages && st.pages.created) || 0) + ' برگه، '
								+ (cptSt.created || 0) + ' پست‌تایپ سفارشی (' + (cptSt.terms || 0) + ' ترم)، '
								+ ((st.orders && st.orders.created) || 0) + ' سفارش و '
								+ (st.media || 0) + ' رسانه.';
							showBanner('warn', summaryTxt, 'اجرای درون‌ریزی واقعی همین بسته در دیتابیس', function () {
								if (dryRunToggle) {
									dryRunToggle.checked = false;
									syncImportButtonLabel();
								}
								if (importForm && typeof importForm.requestSubmit === 'function') {
									importForm.requestSubmit();
								} else if (importBtn) {
									importBtn.click();
								}
							});
						} else {
							resetInspection();
							const errCnt = (cptSt.errors && cptSt.errors.length) ? cptSt.errors.length : 0;
							const scoreTxt = typeof payload.integrity_score === 'number' ? (' | امتیاز یکپارچگی: ' + payload.integrity_score + '٪') : '';
							const doneTxt = 'درون‌ریزی واقعی با موفقیت در دیتابیس انجام شد' + scoreTxt + ': '
								+ ((st.users && st.users.created) || 0) + ' کاربر، '
								+ ((st.products && st.products.created) || 0) + ' محصول، '
								+ ((st.posts && st.posts.created) || 0) + ' نوشته، ' + ((st.pages && st.pages.created) || 0) + ' برگه، '
								+ (cptSt.created || 0) + ' پست‌تایپ سفارشی (' + (cptSt.terms || 0) + ' ترم)، '
								+ ((st.orders && st.orders.created) || 0) + ' سفارش و '
								+ (st.media || 0) + ' رسانه ثبت شد.'
								+ (errCnt > 0 ? ' (تعداد خطای ثبت‌شده در CPT: ' + errCnt + ' — جزئیات در لاگ پایین)' : '');
							showBanner(errCnt > 0 ? 'warn' : 'success', doneTxt);
							lastImportRedirects = Array.isArray(payload.redirects) ? payload.redirects : [];
							if (importRedirectsBox && lastImportRedirects.length > 0) {
								if (importRedirectsLabel) {
									importRedirectsLabel.textContent = lastImportRedirects.length + ' قانون ریدایرکت ۳۰۱ شناسایی شد — آماده دانلود:';
								}
								importRedirectsBox.style.display = 'block';
							}
							loadArchives();
							loadHistory();
						}
						return;
					}
					phase = payload.next_phase || '';
					offset = typeof payload.next_offset === 'number' ? payload.next_offset : 0;
				}
			} catch (err) {
				setProgress(0);
				const eMsg = 'خطا در درون‌ریزی: ' + (err && err.message ? err.message : 'خطای نامشخص');
				showBanner('error', eMsg);
				setLog(eMsg, false);
			} finally {
				setBusy(false);
			}
		});
	}

	const auditDownloadBtn = document.getElementById('sm-btn-download-audit');
	if (auditDownloadBtn) {
		auditDownloadBtn.addEventListener('click', function () {
			if (!lastReportJson) {
				showToast('warn', 'هنوز گزارشی برای دانلود ثبت نشده است.');
				setLog('هنوز گزارشی برای دانلود ثبت نشده است.', false);
				return;
			}
			const blob = new Blob([JSON.stringify(lastReportJson, null, 2)], { type: 'application/json' });
			const url = URL.createObjectURL(blob);
			const a = document.createElement('a');
			a.href = url;
			a.download = 'site-mover-audit-' + Date.now() + '.json';
			document.body.appendChild(a);
			a.click();
			document.body.removeChild(a);
			setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
			showToast('success', 'فایل گزارش ممیزی (JSON) دانلود شد.');
		});
	}

	const copyLogBtn = document.getElementById('sm-btn-copy-log');
	const cancelBtn = document.getElementById('sm-btn-cancel');
	const cleanupBtn = document.getElementById('sm-btn-cleanup');
	if (cleanupBtn) {
		cleanupBtn.addEventListener('click', async function () {
			if (!window.confirm('آیا از پاک‌سازی کامل پوشه فایل‌های موقت خروجی و درون‌ریزی مطمئن هستید؟')) {
				return;
			}
			await withButtonBusy(cleanupBtn, 'در حال پاک‌سازی...', async function () {
				try {
					const fd = new FormData();
					fd.append('action', 'sm_cleanup_tmp');
					fd.append('nonce', SM_Ajax.nonce);
					const data = await postAjax(fd, 0);
					setLog(data, false);
					if (data && data.success) {
						pendingExportBridge = null;
						resetInspection();
						if (downloadSlot) downloadSlot.innerHTML = '';
						if (typeof loadArchives === 'function') loadArchives();
						showBanner('success', (data.data && data.data.message) ? data.data.message : 'فایل‌های موقت پاک‌سازی شدند.');
					} else {
						showBanner('error', extractErrorMessage(data, 'پاک‌سازی فایل‌های موقت ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در پاک‌سازی: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}

	if (cancelBtn) {
		cancelBtn.addEventListener('click', function () {
			cancelRequested = true;
			if (activeAbortCtrl) {
				try { activeAbortCtrl.abort(); } catch (e) {}
			}
			showBanner('warn', 'درخواست توقف عملیات ارسال شد...');
		});
	}

	if (copyLogBtn) {
		copyLogBtn.addEventListener('click', async function () {
			if (!logBox) return;
			const ok = await copyTextSafe(logBox.textContent || '');
			if (ok) {
				showToast('success', 'متن لاگ در کلیپ‌بورد کپی شد.');
				copyLogBtn.textContent = 'کپی شد!';
				setTimeout(function () { copyLogBtn.textContent = 'کپی لاگ'; }, 1500);
			} else {
				showToast('warn', 'مرورگر اجازه کپی خودکار را نداد.');
			}
		});
	}

	// --- Managed Archives (Export & Import/Inbox CRUD — v4.2.0) ---
	const archivesContainer = document.getElementById('sm-archives-container');
	const archivesSummary = document.getElementById('sm-archives-summary');
	const archivesCountBadge = document.getElementById('sm-archives-count-badge');
	const refreshArchivesBtn = document.getElementById('sm-btn-refresh-archives');

	function syncInboxDropdown(inboxFiles) {
		if (!inboxSelect || !Array.isArray(inboxFiles)) return;
		const currentVal = inboxSelect.value;
		inboxSelect.innerHTML = '';
		const defOpt = document.createElement('option');
		defOpt.value = '';
		defOpt.textContent = '— یا انتخاب فایل حجیم از uploads/site-mover-inbox/ —';
		inboxSelect.appendChild(defOpt);
		inboxFiles.forEach(function (f) {
			const opt = document.createElement('option');
			opt.value = (typeof f === 'object' && f.name) ? f.name : f;
			opt.textContent = (typeof f === 'object' && f.label) ? f.label : f;
			inboxSelect.appendChild(opt);
		});
		if (currentVal) {
			inboxSelect.value = currentVal;
		}
	}

	function renderArchives(data) {
		if (!archivesContainer) return;
		const items = (data && data.items) ? data.items : [];
		if (archivesCountBadge) {
			archivesCountBadge.textContent = String(items.length);
		}
		if (archivesSummary) {
			archivesSummary.textContent = items.length > 0
				? (items.length + ' نسخه روی سرور موجود است (فضای اشغال‌شده: ' + (data.total_size_mb || 0) + ' مگابایت)')
				: 'هیچ فایل خروجی یا ورودی روی سرور ذخیره نشده است.';
		}
		if (data && data.inbox_files) {
			syncInboxDropdown(data.inbox_files);
		}
		if (!items.length) {
			archivesContainer.innerHTML = '<p style="margin:0;font-size:13px;color:#64748b;">هیچ نسخه بکاپ یا فایل موقتی روی سرور وجود ندارد.</p>';
			return;
		}
		const wrap = document.createElement('div');
		wrap.className = 'sm-table-wrap';
		const table = document.createElement('table');
		table.className = 'sm-table';
		table.innerHTML = '<thead><tr><th>نوع</th><th>نام فایل / شناسه</th><th>حجم</th><th>تاریخ (UTC)</th><th>عملیات</th></tr></thead>';
		const tbody = document.createElement('tbody');

		items.forEach(function (it) {
			const tr = document.createElement('tr');

			const tdType = document.createElement('td');
			const badge = document.createElement('span');
			badge.className = 'sm-badge' + (it.scope === 'export' ? ' sm-badge-core' : '');
			badge.textContent = it.scope_label || it.scope;
			tdType.appendChild(badge);

			const tdName = document.createElement('td');
			const code = document.createElement('code');
			code.textContent = it.filename;
			tdName.appendChild(code);

			const tdSize = document.createElement('td');
			tdSize.style.fontVariantNumeric = 'tabular-nums';
			tdSize.textContent = (it.size_mb || 0) + ' MB';

			const tdDate = document.createElement('td');
			tdDate.style.direction = 'ltr';
			tdDate.style.textAlign = 'right';
			tdDate.style.fontVariantNumeric = 'tabular-nums';
			tdDate.textContent = it.modified_at || '';

			const tdAct = document.createElement('td');
			const grp = document.createElement('div');
			grp.className = 'sm-btn-group';

			if (it.scope === 'inbox') {
				const btnUse = document.createElement('button');
				btnUse.type = 'button';
				btnUse.className = 'sm-btn sm-btn-secondary sm-btn-sm';
				btnUse.textContent = 'درون‌ریزی';
				btnUse.addEventListener('click', function () {
					activateTab('tab-import');
					if (zipFileInput) zipFileInput.value = '';
					if (inboxSelect) inboxSelect.value = it.id;
					resetInspection();
					if (inspectBtn) inspectBtn.click();
				});
				grp.appendChild(btnUse);
			}

			if (it.scope === 'export') {
				const btnImpExp = document.createElement('button');
				btnImpExp.type = 'button';
				btnImpExp.className = 'sm-btn sm-btn-secondary sm-btn-sm';
				btnImpExp.textContent = 'درون‌ریزی';
				btnImpExp.addEventListener('click', function () {
					activateTab('tab-import');
					if (zipFileInput) zipFileInput.value = '';
					if (inboxSelect) inboxSelect.value = '';
					resetInspection();
					runZipInspection({ export_job: it.id, export_file: it.filename });
				});
				grp.appendChild(btnImpExp);

				const btnCopyInb = document.createElement('button');
				btnCopyInb.type = 'button';
				btnCopyInb.className = 'sm-btn sm-btn-secondary sm-btn-sm';
				btnCopyInb.textContent = 'کپی به Inbox';
				btnCopyInb.addEventListener('click', function () {
					withButtonBusy(btnCopyInb, 'در حال کپی...', async function () {
						const fd = new FormData();
						fd.append('action', 'sm_copy_export_to_inbox');
						fd.append('nonce', SM_Ajax.nonce);
						fd.append('job', it.id);
						fd.append('file', it.filename);
						const res = await postAjax(fd, 0);
						if (res && res.success) {
							showBanner('success', (res.data && res.data.message) ? res.data.message : 'به Inbox کپی شد.');
							if (res.data && res.data.archives) renderArchives(res.data.archives);
						} else {
							showBanner('error', extractErrorMessage(res, 'کپی به Inbox ناموفق بود.'));
						}
					});
				});
				grp.appendChild(btnCopyInb);
			}

			if (it.scope === 'export' || it.scope === 'inbox') {
				const btnSendArch = document.createElement('button');
				btnSendArch.type = 'button';
				btnSendArch.className = 'sm-btn sm-btn-primary sm-btn-sm';
				btnSendArch.textContent = 'ارسال به مقصد';
				btnSendArch.addEventListener('click', function () {
					openSendBackupModal({
						scope: it.scope,
						job: it.scope === 'export' ? it.id : '',
						file: it.filename,
						size_mb: it.size_mb || 0
					});
				});
				grp.appendChild(btnSendArch);
			}

			if (it.download_url) {
				const aDl = document.createElement('a');
				aDl.href = it.download_url;
				aDl.className = 'sm-btn sm-btn-secondary sm-btn-sm';
				aDl.style.textDecoration = 'none';
				aDl.textContent = 'دانلود';
				grp.appendChild(aDl);
			}

			const btnDel = document.createElement('button');
			btnDel.type = 'button';
			btnDel.className = 'sm-btn sm-btn-danger sm-btn-sm';
			btnDel.textContent = 'حذف';
			btnDel.addEventListener('click', async function () {
				if (!window.confirm('آیا از حذف دائمی «' + it.filename + '» مطمئن هستید؟')) {
					return;
				}
				btnDel.disabled = true;
				try {
					const fd = new FormData();
					fd.append('action', 'sm_delete_archive');
					fd.append('nonce', SM_Ajax.nonce);
					fd.append('scope', it.scope);
					fd.append('item_id', it.id);
					const res = await postAjax(fd, 0);
					if (res && res.success) {
						showBanner('success', (res.data && res.data.message) ? res.data.message : 'نسخه با موفقیت حذف شد.');
						if (res.data && res.data.archives) {
							renderArchives(res.data.archives);
						} else {
							loadArchives();
						}
					} else {
						showBanner('error', (res && res.data && res.data.message) ? res.data.message : 'حذف نسخه ناموفق بود.');
						btnDel.disabled = false;
					}
				} catch (err) {
					showBanner('error', 'خطا در حذف نسخه: ' + (err && err.message ? err.message : 'خطای نامشخص'));
					btnDel.disabled = false;
				}
			});
			grp.appendChild(btnDel);

			tdAct.appendChild(grp);
			tr.appendChild(tdType);
			tr.appendChild(tdName);
			tr.appendChild(tdSize);
			tr.appendChild(tdDate);
			tr.appendChild(tdAct);
			tbody.appendChild(tr);
		});

		table.appendChild(tbody);
		wrap.appendChild(table);
		archivesContainer.innerHTML = '';
		archivesContainer.appendChild(wrap);
	}

	async function loadArchives() {
		if (!archivesContainer) return false;
		try {
			const fd = new FormData();
			fd.append('action', 'sm_list_archives');
			fd.append('nonce', SM_Ajax.nonce);
			const res = await postAjax(fd, 0);
			if (res && res.success && res.data) {
				renderArchives(res.data);
				return true;
			}
			archivesContainer.innerHTML = '';
			const errP = document.createElement('p');
			errP.style.cssText = 'margin:0;font-size:13px;color:#b91c1c;';
			errP.textContent = extractErrorMessage(res, 'خطا در دریافت فهرست نسخه‌ها.');
			archivesContainer.appendChild(errP);
			return false;
		} catch (err) {
			archivesContainer.innerHTML = '';
			const errP = document.createElement('p');
			errP.style.cssText = 'margin:0;font-size:13px;color:#b91c1c;';
			errP.textContent = 'خطا در دریافت فهرست نسخه‌ها: ' + (err && err.message ? err.message : 'خطای نامشخص');
			archivesContainer.appendChild(errP);
			return false;
		}
	}

	if (refreshArchivesBtn) {
		refreshArchivesBtn.addEventListener('click', function () {
			withButtonBusy(refreshArchivesBtn, 'در حال بروزرسانی...', async function () {
				const ok = await loadArchives();
				if (ok) {
					showToast('success', 'فهرست نسخه‌های خروجی و ورودی به‌روز شد.');
				} else {
					showToast('error', 'بروزرسانی فهرست نسخه‌ها ناموفق بود.');
				}
			});
		});
	}
	loadArchives();

	// --- One-Way Live Site-to-Site Sync Controller (v5.0.0) ---
	const syncForm = document.getElementById('sm-sync-form');
	const syncModeSel = document.getElementById('sm-sync-mode');
	const syncSourcePanel = document.getElementById('sm-sync-source-panel');
	const syncDestPanel = document.getElementById('sm-sync-dest-panel');
	const syncSecretInput = document.getElementById('sm-sync-secret');
	const genSecretBtn = document.getElementById('sm-btn-gen-secret');
	const copySecretBtn = document.getElementById('sm-btn-copy-secret');
	const testSyncBtn = document.getElementById('sm-btn-test-sync');
	const syncModeBadge = document.getElementById('sm-sync-mode-badge');
	const syncLogsContainer = document.getElementById('sm-sync-logs-container');
	const refreshSyncLogBtn = document.getElementById('sm-btn-refresh-sync-log');
	const clearSyncLogBtn = document.getElementById('sm-btn-clear-sync-log');

	function updateSyncModeUI() {
		if (!syncModeSel) return;
		const mode = syncModeSel.value;
		if (syncSourcePanel) syncSourcePanel.style.display = (mode === 'source') ? 'block' : 'none';
		if (syncDestPanel) syncDestPanel.style.display = (mode === 'destination') ? 'block' : 'none';
		if (testSyncBtn) testSyncBtn.style.display = (mode === 'source') ? 'inline-flex' : 'none';
		const diffCardEl = document.getElementById('sm-sync-diff-card');
		if (diffCardEl) diffCardEl.style.display = (mode === 'source') ? 'block' : 'none';
		if (syncModeBadge) {
			const pausedCb = syncForm ? syncForm.querySelector('input[name="sync_paused"]') : null;
			const isPaused = (mode === 'source' && pausedCb && pausedCb.checked);
			syncModeBadge.textContent = isPaused ? 'مبدا (متوقف موقت)' : (mode === 'source' ? 'مبدا' : (mode === 'destination' ? 'مقصد' : 'غیرفعال'));
			syncModeBadge.className = 'sm-badge' + (mode !== 'disabled' && !isPaused ? ' sm-badge-core' : '');
		}
	}
	if (syncModeSel) {
		syncModeSel.addEventListener('change', updateSyncModeUI);
	}
	const syncPausedCb = syncForm ? syncForm.querySelector('input[name="sync_paused"]') : null;
	if (syncPausedCb) {
		syncPausedCb.addEventListener('change', updateSyncModeUI);
	}
	updateSyncModeUI();

	const saveSyncBtn = document.getElementById('sm-btn-save-sync');
	const saveSyncFeedback = document.getElementById('sm-sync-save-feedback');
	const syncDirtyNote = document.getElementById('sm-sync-dirty-note');
	const toggleSecretBtn = document.getElementById('sm-btn-toggle-secret');
	const copyEndpointBtn = document.getElementById('sm-btn-copy-endpoint');
	const destEndpointCode = document.getElementById('sm-dest-endpoint-code');

	function clearDiffResults() {
		lastDiffReport = null;
		if (diffKpiStrip) diffKpiStrip.style.display = 'none';
		if (diffToolbar) diffToolbar.style.display = 'none';
		if (exportDiffBtn) exportDiffBtn.style.display = 'none';
		if (syncAllDiffBtn) syncAllDiffBtn.style.display = 'none';
		if (diffMetaInfo) {
			diffMetaInfo.textContent = 'محتوای سایت مبدا و مقصد را به صورت خودکار مقایسه کنید و هر بخش یا رکورد را دقیقاً با یک کلیک همگام‌سازی یا یکسان‌سازی نمایید.';
		}
		if (diffAccordions) {
			diffAccordions.innerHTML = '<p style="margin:0;font-size:13px;color:#64748b;">برای بررسی دقیق تفاوت محصولات، مقالات، برگه‌ها، پست‌تایپ‌های سفارشی، تاکسونومی‌ها و دسته‌بندی‌ها، کاربران و سفارش‌ها روی «اسکن و مقایسه زنده دو سایت» کلیک کنید.</p>';
		}
	}

	const syncRemoteUrlInput = document.getElementById('sm-sync-remote-url');
	if (syncRemoteUrlInput) {
		syncRemoteUrlInput.addEventListener('change', clearDiffResults);
	}

	function setSyncInlineFeedback(type, msg) {
		if (!saveSyncFeedback) return;
		saveSyncFeedback.className = 'sm-inline-feedback is-' + (type || 'success');
		saveSyncFeedback.textContent = msg || '';
		saveSyncFeedback.style.display = msg ? 'inline-flex' : 'none';
	}

	function markSyncDirty(dirty) {
		if (syncDirtyNote) syncDirtyNote.style.display = dirty ? 'inline-flex' : 'none';
		if (dirty && saveSyncFeedback) saveSyncFeedback.style.display = 'none';
	}

	function isIgnoredSyncDirtyTarget(target) {
		if (!target) return true;
		if (target.id === 'sm-sync-target-select' || target.id === 'sm-sync-target-label') return true;
		if (target.closest && target.closest('button')) return true;
		return false;
	}

	if (syncForm) {
		syncForm.addEventListener('input', function (e) {
			if (isIgnoredSyncDirtyTarget(e.target)) return;
			markSyncDirty(true);
		});
		syncForm.addEventListener('change', function (e) {
			if (isIgnoredSyncDirtyTarget(e.target)) return;
			markSyncDirty(true);
		});
	}

	if (toggleSecretBtn && syncSecretInput) {
		toggleSecretBtn.addEventListener('click', function () {
			const isPwd = syncSecretInput.type === 'password';
			syncSecretInput.type = isPwd ? 'text' : 'password';
			toggleSecretBtn.textContent = isPwd ? 'مخفی کردن' : 'نمایش کلید';
		});
	}

	if (copyEndpointBtn && destEndpointCode) {
		copyEndpointBtn.addEventListener('click', async function () {
			const ok = await copyTextSafe((destEndpointCode.textContent || '').trim());
			if (ok) {
				showToast('success', 'آدرس اندپوینت دریافت ایمن کپی شد.');
				copyEndpointBtn.textContent = 'کپی شد!';
				setTimeout(function () { copyEndpointBtn.textContent = 'کپی آدرس'; }, 1500);
			}
		});
	}

	if (genSecretBtn && syncSecretInput) {
		genSecretBtn.addEventListener('click', function () {
			withButtonBusy(genSecretBtn, 'در حال تولید...', async function () {
				const fd = new FormData();
				fd.append('action', 'sm_generate_sync_secret');
				fd.append('nonce', SM_Ajax.nonce);
				try {
					const res = await postAjax(fd, 0);
					if (res && res.success && res.data && res.data.secret) {
						syncSecretInput.type = 'text';
						if (toggleSecretBtn) toggleSecretBtn.textContent = 'مخفی کردن';
						syncSecretInput.value = res.data.secret;
						markSyncDirty(true);
						showBanner('success', 'کلید امنیتی ۲۵۶بیتی تولید شد. روی «ذخیره تنظیمات اتصال زنده» کلیک کنید و همین کلید را در سایت دوم وارد نمایید.');
					} else {
						showBanner('error', extractErrorMessage(res, 'تولید کلید ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در تولید کلید: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}

	if (copySecretBtn && syncSecretInput) {
		copySecretBtn.addEventListener('click', async function () {
			if (!syncSecretInput.value) {
				showToast('warn', 'ابتدا کلید مشترک را تولید یا وارد کنید.');
				return;
			}
			const ok = await copyTextSafe(syncSecretInput.value);
			if (ok) {
				showToast('success', 'کلید امنیتی در کلیپ‌بورد کپی شد.');
				copySecretBtn.textContent = 'کپی شد!';
				setTimeout(function () { copySecretBtn.textContent = 'کپی کلید'; }, 1500);
			} else {
				showToast('warn', 'مرورگر اجازه کپی خودکار را نداد؛ کلید را به صورت دستی کپی کنید.');
			}
		});
	}

	if (syncForm) {
		syncForm.addEventListener('submit', function (e) {
			e.preventDefault();
			const mode = syncModeSel ? syncModeSel.value : 'disabled';
			const secretVal = syncSecretInput ? syncSecretInput.value.trim() : '';
			const remoteInput = document.getElementById('sm-sync-remote-url');
			if (remoteInput && remoteInput.value.trim() && !/^https?:\/\//i.test(remoteInput.value.trim())) {
				remoteInput.value = 'https://' + remoteInput.value.trim().replace(/^\/+/, '');
			}
			if (mode !== 'disabled' && secretVal.length < 24) {
				const errMsg = 'کلید مشترک امنیتی باید حداقل ۲۴ کاراکتر باشد (از دکمه «تولید کلید امن» استفاده کنید).';
				setSyncInlineFeedback('error', errMsg);
				showBanner('error', errMsg);
				if (syncSecretInput) syncSecretInput.focus();
				return;
			}
			if (mode === 'source' && (!remoteInput || !remoteInput.value.trim())) {
				const errMsg = 'لطفاً آدرس سایت مقصد (مانند https://new-site.com) را وارد کنید.';
				setSyncInlineFeedback('error', errMsg);
				showBanner('error', errMsg);
				if (remoteInput) remoteInput.focus();
				return;
			}

			withButtonBusy(saveSyncBtn, 'در حال ذخیره تنظیمات...', async function () {
				const fd = new FormData(syncForm);
				fd.append('action', 'sm_save_sync_settings');
				fd.append('nonce', SM_Ajax.nonce);
				try {
					const res = await postAjax(fd, 0);
					if (res && res.success) {
						const savedCfg = (res.data && res.data.settings) ? res.data.settings : null;
						if (savedCfg) {
							if (remoteInput && typeof savedCfg.remote_url === 'string') {
								remoteInput.value = savedCfg.remote_url;
							}
							const allowedSrcInput = document.getElementById('sm-sync-allowed-src');
							if (allowedSrcInput && typeof savedCfg.allowed_source_url === 'string') {
								allowedSrcInput.value = savedCfg.allowed_source_url;
							}
							const tSel = document.getElementById('sm-sync-target-select');
							if (tSel && typeof savedCfg.active_target_id === 'string') {
								tSel.value = savedCfg.active_target_id;
							}
						}
						updateSyncModeUI();
						markSyncDirty(false);
						const okMsg = (res.data && res.data.message) ? res.data.message : 'تنظیمات با موفقیت ذخیره شد.';
						setSyncInlineFeedback('success', okMsg);
						showBanner('success', okMsg);
						setLog(res.data, false);
					} else {
						const errMsg = (res && res.data && res.data.message) ? res.data.message : 'ذخیره تنظیمات ناموفق بود.';
						setSyncInlineFeedback('error', errMsg);
						showBanner('error', errMsg);
					}
				} catch (err) {
					const errMsg = 'خطا در ذخیره تنظیمات: ' + (err && err.message ? err.message : 'خطای نامشخص');
					setSyncInlineFeedback('error', errMsg);
					showBanner('error', errMsg);
				}
			});
		});
	}

	if (testSyncBtn && syncForm) {
		testSyncBtn.addEventListener('click', function () {
			withButtonBusy(testSyncBtn, 'در حال تست اتصال...', async function () {
				setSyncInlineFeedback('warn', 'در حال ارسال درخواست امضاشده HMAC-SHA256...');
				try {
					const fd = new FormData(syncForm);
					fd.append('action', 'sm_test_sync_connection');
					fd.append('nonce', SM_Ajax.nonce);
					const res = await postAjax(fd, 0);
					setLog(res, false);
					if (res && res.success) {
						const d = res.data || {};
						const rm = d.remote || {};
						const lat = d.latency_ms ? (' — تأخیر: ' + d.latency_ms + 'ms') : '';
						const meta = rm.php_version ? (' | PHP ' + rm.php_version + ' / WP ' + (rm.wp_version || '?') + (rm.hpos_enabled ? ' / HPOS' : '')) : '';
						const skewWarn = (d.clock_skew_sec && d.clock_skew_sec > 60) ? (' (هشدار: اختلاف ساعت سرورها ' + d.clock_skew_sec + ' ثانیه است!)') : '';
						const fullMsg = (d.message || 'اتصال برقرار شد!') + lat + meta + skewWarn;
						setSyncInlineFeedback(skewWarn ? 'warn' : 'success', fullMsg);
						showBanner(skewWarn ? 'warn' : 'success', fullMsg);
					} else {
						const errMsg = (res && res.data && res.data.message) ? res.data.message : 'اتصال به سایت مقصد ناموفق بود.';
						setSyncInlineFeedback('error', errMsg);
						showBanner('error', errMsg);
					}
					loadSyncLogs();
				} catch (err) {
					const eMsg = 'خطا در تست اتصال: ' + (err && err.message ? err.message : 'خطای نامشخص');
					setSyncInlineFeedback('error', eMsg);
					showBanner('error', eMsg);
				}
			});
		});
	}

	function renderSyncLogs(logs) {
		if (!syncLogsContainer) return;
		if (!logs || !logs.length) {
			syncLogsContainer.innerHTML = '<p style="margin:0;font-size:13px;color:#64748b;">هنوز رویداد همگام‌سازی ثبت نشده است.</p>';
			return;
		}
		const wrap = document.createElement('div');
		wrap.className = 'sm-table-wrap';
		const table = document.createElement('table');
		table.className = 'sm-table';
		table.innerHTML = '<thead><tr><th>زمان (UTC)</th><th>جهت</th><th>بخش</th><th>شناسه</th><th>وضعیت</th><th>پیام / تأخیر</th></tr></thead>';
		const tbody = document.createElement('tbody');
		logs.forEach(function (row) {
			const tr = document.createElement('tr');
			const dirLabel = row.direction === 'push' ? 'ارسال (Push)' : (row.direction === 'receive' ? 'دریافت (Receive)' : 'تست (Ping)');
			const ok = row.status === 'ok';
			tr.innerHTML =
				'<td style="direction:ltr;text-align:right;font-variant-numeric:tabular-nums;"></td>' +
				'<td></td>' +
				'<td><code></code></td>' +
				'<td><code></code></td>' +
				'<td><span class="sm-badge ' + (ok ? 'sm-badge-core' : '') + '"></span></td>' +
				'<td></td>';
			const tds = tr.querySelectorAll('td');
			tds[0].textContent = row.time || '';
			tds[1].textContent = dirLabel;
			tds[2].querySelector('code').textContent = row.entity || '';
			tds[3].querySelector('code').textContent = row.label || '—';
			tds[4].querySelector('span').textContent = ok ? 'موفق' : 'خطا';
			tds[5].textContent = (row.message || '') + (row.latency_ms ? ' (' + row.latency_ms + 'ms)' : '');
			tbody.appendChild(tr);
		});
		table.appendChild(tbody);
		wrap.appendChild(table);
		syncLogsContainer.innerHTML = '';
		syncLogsContainer.appendChild(wrap);
	}

	async function loadSyncLogs() {
		if (!syncLogsContainer) return false;
		try {
			const fd = new FormData();
			fd.append('action', 'sm_get_sync_logs');
			fd.append('nonce', SM_Ajax.nonce);
			const res = await postAjax(fd, 0);
			if (res && res.success && res.data) {
				renderSyncLogs(res.data.logs || []);
				return true;
			}
			return false;
		} catch (e) {
			return false;
		}
	}

	if (refreshSyncLogBtn) {
		refreshSyncLogBtn.addEventListener('click', function () {
			withButtonBusy(refreshSyncLogBtn, 'در حال بروزرسانی...', async function () {
				const ok = await loadSyncLogs();
				if (ok) {
					showToast('success', 'گزارش تراکنش‌های همگام‌سازی به‌روز شد.');
				} else {
					showToast('error', 'بروزرسانی گزارش همگام‌سازی ناموفق بود.');
				}
			});
		});
	}
	if (clearSyncLogBtn) {
		clearSyncLogBtn.addEventListener('click', function () {
			if (!window.confirm('آیا از پاک کردن کامل لاگ ۵۰ رویداد اخیر همگام‌سازی مطمئن هستید؟')) {
				return;
			}
			withButtonBusy(clearSyncLogBtn, 'در حال پاک کردن...', async function () {
				try {
					const fd = new FormData();
					fd.append('action', 'sm_clear_sync_logs');
					fd.append('nonce', SM_Ajax.nonce);
					const res = await postAjax(fd, 0);
					if (res && res.success) {
						renderSyncLogs([]);
						showBanner('success', 'لاگ همگام‌سازی پاک شد.');
					} else {
						showBanner('error', extractErrorMessage(res, 'پاک کردن لاگ همگام‌سازی ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در پاک کردن لاگ همگام‌سازی: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}
	loadSyncLogs();

	// --- Live Two-Site Diff & Reconciliation Accordion Controller (v6.0.0) ---
	const scanDiffBtn = document.getElementById('sm-btn-scan-diff');
	const syncAllDiffBtn = document.getElementById('sm-btn-sync-all-diff');
	const exportDiffBtn = document.getElementById('sm-btn-export-diff');
	const retryFailedBtn = document.getElementById('sm-btn-retry-failed');
	const clearFailedBtn = document.getElementById('sm-btn-clear-failed');
	const failedBadge = document.getElementById('sm-failed-count-badge');
	const diffMetaInfo = document.getElementById('sm-diff-meta-info');
	const diffKpiStrip = document.getElementById('sm-diff-kpi-strip');
	const diffToolbar = document.getElementById('sm-diff-toolbar');
	const diffAccordions = document.getElementById('sm-diff-accordions');
	const diffSearchInput = document.getElementById('sm-diff-search');
	const diffFilterPills = document.getElementById('sm-diff-filter-pills');
	const syncDelaySelect = document.getElementById('sm-sync-delay');

	let lastDiffReport = null;
	let currentDiffFilter = 'all';
	let currentDiffQuery = '';

	function updateFailedBadge(count) {
		const n = Math.max(0, Number(count) || 0);
		const badgeEl = document.getElementById('sm-failed-count-badge');
		if (badgeEl) badgeEl.textContent = String(n);
		if (clearFailedBtn) clearFailedBtn.style.display = n > 0 ? 'inline-flex' : 'none';
	}

	function recomputeDiffKpis() {
		if (!lastDiffReport || !Array.isArray(lastDiffReport.sections)) return;
		let total = 0, synced = 0, outdated = 0, missing = 0, orphans = 0;
		lastDiffReport.sections.forEach(function (sec) {
			let st = 0, ss = 0, so = 0, sm = 0, sor = 0;
			(sec.items || []).forEach(function (it) {
				if (it.diff_state === 'orphan') {
					sor++;
					return;
				}
				st++;
				if (it.diff_state === 'synced') ss++;
				else if (it.diff_state === 'outdated') so++;
				else sm++;
			});
			sec.stats = { total: st, synced: ss, outdated: so, missing: sm, orphans: sor };
			total += st; synced += ss; outdated += so; missing += sm; orphans += sor;
		});
		lastDiffReport.summary = { total: total, synced: synced, outdated: outdated, missing: missing, orphans: orphans };
		const elT = document.getElementById('sm-kpi-total');
		const elS = document.getElementById('sm-kpi-synced');
		const elO = document.getElementById('sm-kpi-outdated');
		const elM = document.getElementById('sm-kpi-missing');
		const elOr = document.getElementById('sm-kpi-orphans');
		if (elT) elT.textContent = String(total);
		if (elS) elS.textContent = String(synced);
		if (elO) elO.textContent = String(outdated);
		if (elM) elM.textContent = String(missing);
		if (elOr) elOr.textContent = String(orphans);
		if (syncAllDiffBtn) {
			const pending = outdated + missing;
			syncAllDiffBtn.style.display = pending > 0 ? 'inline-flex' : 'none';
			syncAllDiffBtn.textContent = 'همگام‌سازی همه تفاوت‌ها (' + pending + ')';
		}
		if (diffFilterPills) {
			const countsMap = { all: total + orphans, missing: missing, outdated: outdated, orphan: orphans, synced: synced };
			const labelsMap = { all: 'همه موارد', missing: 'ناموجود در مقصد', outdated: 'نیازمند آپدیت', orphan: 'اضافی در مقصد', synced: 'هماهنگ' };
			diffFilterPills.querySelectorAll('.sm-pill').forEach(function (pill) {
				const fk = pill.getAttribute('data-filter') || 'all';
				pill.textContent = (labelsMap[fk] || fk) + ' (' + (countsMap[fk] || 0) + ')';
			});
		}
	}

	async function pushSingleDiffItem(itemObj) {
		const fd = syncForm ? new FormData(syncForm) : new FormData();
		fd.append('action', 'sm_sync_single_item');
		fd.append('nonce', SM_Ajax.nonce);
		fd.append('from_sync_form', '1');
		fd.append('entity', itemObj.entity);
		fd.append('object_id', String(itemObj.id));
		if (itemObj.taxonomy) {
			fd.append('taxonomy', String(itemObj.taxonomy));
		}
		const res = await postAjax(fd, 1, isRunningJob);
		if (res && res.data && typeof res.data.failed_count === 'number') {
			updateFailedBadge(res.data.failed_count);
		}
		if (res && res.success) {
			itemObj.diff_state = 'synced';
			itemObj.diff_reason = 'هماهنگ و یکسان';
			const newDestId = (res.data && (res.data.dest_id || (res.data.remote && res.data.remote.dest_id))) || 0;
			if (newDestId) {
				itemObj.dest_id = newDestId;
			}
			return { ok: true, message: (res.data && res.data.message) ? res.data.message : 'همگام‌سازی شد.' };
		}
		return { ok: false, message: extractErrorMessage(res, 'خطا در همگام‌سازی.') };
	}

	async function trashSingleOrphan(secObj, itemObj) {
		const fd = syncForm ? new FormData(syncForm) : new FormData();
		fd.append('action', 'sm_trash_sync_orphan');
		fd.append('nonce', SM_Ajax.nonce);
		fd.append('from_sync_form', '1');
		fd.append('entity', itemObj.entity);
		fd.append('dest_id', String(itemObj.dest_id));
		if (itemObj.taxonomy) fd.append('taxonomy', String(itemObj.taxonomy));
		if (itemObj.post_type) fd.append('post_type', String(itemObj.post_type));
		const res = await postAjax(fd, 0);
		if (res && res.success) {
			secObj.items = (secObj.items || []).filter(function (x) { return x !== itemObj; });
			return { ok: true, message: (res.data && res.data.message) ? res.data.message : 'رکورد اضافی حذف شد.' };
		}
		return { ok: false, message: extractErrorMessage(res, 'حذف رکورد اضافی ناموفق بود.') };
	}

	async function runBatchDiffSync(itemsList, label) {
		if (!itemsList || !itemsList.length) {
			showBanner('success', 'موردی برای همگام‌سازی وجود ندارد.');
			return;
		}
		setBusy(true);
		const delayMs = syncDelaySelect ? Math.max(0, parseInt(syncDelaySelect.value, 10) || 0) : 150;
		let okCount = 0;
		let failCount = 0;
		try {
			for (let i = 0; i < itemsList.length; i++) {
				if (cancelRequested) {
					showBanner('warn', 'عملیات همگام‌سازی دسته‌ای توسط کاربر متوقف شد (' + okCount + ' مورد انجام شد).');
					break;
				}
				const it = itemsList[i];
				const pct = Math.max(5, Math.round(((i + 1) / itemsList.length) * 100));
				setProgress(pct);
				setLog('در حال همگام‌سازی (' + (i + 1) + ' از ' + itemsList.length + '): ' + (it.title || ('#' + it.id)) + ' ...', false);
				try {
					const r = await pushSingleDiffItem(it);
					if (r.ok) okCount++;
					else failCount++;
				} catch (itemErr) {
					if (cancelRequested || (itemErr && itemErr.name === 'AbortError')) {
						showBanner('warn', 'عملیات همگام‌سازی دسته‌ای توسط کاربر متوقف شد (' + okCount + ' مورد انجام شد).');
						break;
					}
					failCount++;
				}
				if (delayMs > 0 && i < itemsList.length - 1) {
					await new Promise(function (resolve) { setTimeout(resolve, delayMs); });
				}
			}
			recomputeDiffKpis();
			renderDiffAccordions();
			loadSyncLogs();
			if (!cancelRequested) {
				showBanner(failCount > 0 ? 'warn' : 'success', label + ' تکمیل شد: ' + okCount + ' مورد موفق' + (failCount > 0 ? ('، ' + failCount + ' مورد ناموفق (در صف خطا ثبت شد).') : '.'));
			}
		} catch (err) {
			showBanner('error', 'خطا در همگام‌سازی دسته‌ای: ' + (err && err.message ? err.message : 'خطای نامشخص'));
		} finally {
			setBusy(false);
		}
	}

	function renderDiffAccordions() {
		if (!diffAccordions || !lastDiffReport) return;
		recomputeDiffKpis();
		const q = (currentDiffQuery || '').trim().toLowerCase();
		diffAccordions.innerHTML = '';

		(lastDiffReport.sections || []).forEach(function (sec) {
			const filtered = (sec.items || []).filter(function (it) {
				if (currentDiffFilter !== 'all' && it.diff_state !== currentDiffFilter) return false;
				if (q) {
					const hay = ((it.title || '') + ' ' + (it.business_key || '') + ' ' + (it.diff_reason || '') + ' #' + (it.id || '') + ' #' + (it.dest_id || '')).toLowerCase();
					if (hay.indexOf(q) === -1) return false;
				}
				return true;
			});

			const det = document.createElement('details');
			det.className = 'sm-accordion sm-diff-accordion';
			const pendingInSec = (sec.stats.missing || 0) + (sec.stats.outdated || 0);
			if ((pendingInSec > 0 && filtered.length > 0) || (q && filtered.length > 0)) {
				det.open = true;
			}

			const sum = document.createElement('summary');
			sum.className = 'sm-diff-summary';

			const titleSpan = document.createElement('span');
			titleSpan.className = 'sm-diff-sec-title';
			titleSpan.textContent = sec.title + ' (' + sec.stats.total + ')';
			sum.appendChild(titleSpan);

			const badgesWrap = document.createElement('span');
			badgesWrap.className = 'sm-diff-sec-badges';
			if (sec.stats.missing > 0) {
				const bm = document.createElement('span');
				bm.className = 'sm-status-pill is-missing';
				bm.textContent = sec.stats.missing + ' ناموجود';
				badgesWrap.appendChild(bm);
			}
			if (sec.stats.outdated > 0) {
				const bo = document.createElement('span');
				bo.className = 'sm-status-pill is-outdated';
				bo.textContent = sec.stats.outdated + ' نیازمند آپدیت';
				badgesWrap.appendChild(bo);
			}
			if (sec.stats.orphans > 0) {
				const bor = document.createElement('span');
				bor.className = 'sm-status-pill is-orphan';
				bor.textContent = sec.stats.orphans + ' اضافی';
				badgesWrap.appendChild(bor);
			}
			const bs = document.createElement('span');
			bs.className = 'sm-status-pill is-synced';
			bs.textContent = sec.stats.synced + ' هماهنگ';
			badgesWrap.appendChild(bs);
			if (sec.truncated) {
				const bt = document.createElement('span');
				bt.className = 'sm-status-pill is-outdated';
				bt.textContent = 'محدود به سقف اسکن (بررسی اضافی‌ها متوقف)';
				badgesWrap.appendChild(bt);
			}
			sum.appendChild(badgesWrap);
			det.appendChild(sum);

			const body = document.createElement('div');
			body.className = 'sm-diff-body';
			if (sec.truncated) {
				const truncNote = document.createElement('p');
				truncNote.style.cssText = 'margin:0 0 10px;font-size:12.5px;color:#b45309;background:#fffbeb;border:1px solid #fcd34d;border-radius:6px;padding:8px 10px;';
				truncNote.textContent = 'این بخش به سقف اسکن رسید؛ برای جلوگیری از حذف اشتباه، بررسی موارد اضافی (Orphan) در این بخش متوقف شده است.';
				body.appendChild(truncNote);
			}

			if (pendingInSec > 0) {
				const secBar = document.createElement('div');
				secBar.className = 'sm-diff-sec-bar';
				const secBtn = document.createElement('button');
				secBtn.type = 'button';
				secBtn.className = 'sm-btn sm-btn-secondary sm-btn-sm';
				secBtn.textContent = 'همگام‌سازی همه موارد این بخش (' + pendingInSec + ')';
				secBtn.addEventListener('click', function () {
					if (isRunningJob) return;
					const todo = (sec.items || []).filter(function (x) { return x.diff_state === 'missing' || x.diff_state === 'outdated'; });
					runBatchDiffSync(todo, 'بخش ' + sec.title);
				});
				secBar.appendChild(secBtn);
				body.appendChild(secBar);
			}

			if (!filtered.length) {
				const emptyP = document.createElement('p');
				emptyP.style.cssText = 'margin:8px 0 0 0;font-size:12.5px;color:#64748b;';
				emptyP.textContent = sec.items.length === 0 ? 'هیچ رکوردی در این بخش روی سایت مبدا ثبت نشده است.' : 'موردی با فیلتر فعلی یافت نشد.';
				body.appendChild(emptyP);
			} else {
				const twrap = document.createElement('div');
				twrap.className = 'sm-table-wrap';
				const table = document.createElement('table');
				table.className = 'sm-table';
				table.innerHTML = '<thead><tr><th>شناسه</th><th>عنوان / رکورد</th><th>کلید یکتا</th><th>وضعیت مقایسه</th><th>توضیح تفاوت</th><th>عملیات</th></tr></thead>';
				const tbody = document.createElement('tbody');

				filtered.slice(0, 300).forEach(function (it) {
					const tr = document.createElement('tr');

					const tdId = document.createElement('td');
					tdId.style.fontVariantNumeric = 'tabular-nums';
					const idCode = document.createElement('code');
					idCode.textContent = it.diff_state === 'orphan' ? ('مقصد #' + it.dest_id) : ('#' + it.id + (it.dest_id ? (' -> #' + it.dest_id) : ''));
					tdId.appendChild(idCode);

					const tdTitle = document.createElement('td');
					tdTitle.textContent = it.title || ('#' + (it.id || it.dest_id));

					const tdKey = document.createElement('td');
					const keyCode = document.createElement('code');
					keyCode.textContent = it.business_key || '—';
					tdKey.appendChild(keyCode);

					const tdState = document.createElement('td');
					const pill = document.createElement('span');
					pill.className = 'sm-status-pill is-' + it.diff_state;
					pill.textContent = it.diff_state === 'synced' ? 'هماهنگ' : (it.diff_state === 'outdated' ? 'نیازمند آپدیت' : (it.diff_state === 'orphan' ? 'اضافی در مقصد' : 'ناموجود در مقصد'));
					tdState.appendChild(pill);

					const tdReason = document.createElement('td');
					tdReason.style.fontSize = '12px';
					tdReason.textContent = it.diff_reason || '';

					const tdAct = document.createElement('td');
					if (it.diff_state === 'synced') {
						const okTxt = document.createElement('span');
						okTxt.style.cssText = 'font-size:12px;color:#059669;font-weight:600;';
						okTxt.textContent = 'به‌روز است';
						tdAct.appendChild(okTxt);
					} else if (it.diff_state === 'orphan') {
						if (['user', 'order'].indexOf(it.entity) !== -1) {
							const protTxt = document.createElement('span');
							protTxt.style.cssText = 'font-size:12px;color:#64748b;';
							protTxt.textContent = 'محافظت‌شده';
							tdAct.appendChild(protTxt);
						} else {
							const btnOrph = document.createElement('button');
							btnOrph.type = 'button';
							btnOrph.className = 'sm-btn sm-btn-danger sm-btn-sm';
							btnOrph.textContent = 'انتقال به زباله‌دان مقصد';
							btnOrph.addEventListener('click', async function () {
								if (isRunningJob || btnOrph.disabled) return;
								if (!window.confirm('آیا مطمئن هستید که رکورد اضافی «' + (it.title || ('#' + it.dest_id)) + '» روی سایت مقصد به زباله‌دان منتقل شود؟')) return;
								btnOrph.disabled = true;
								btnOrph.textContent = 'در حال پاکسازی...';
								try {
									const r = await trashSingleOrphan(sec, it);
									if (r.ok) {
										renderDiffAccordions();
										loadSyncLogs();
										showBanner('success', r.message);
									} else {
										btnOrph.disabled = false;
										btnOrph.textContent = 'انتقال به زباله‌دان مقصد';
										showBanner('error', r.message);
									}
								} catch (e) {
									btnOrph.disabled = false;
									btnOrph.textContent = 'انتقال به زباله‌دان مقصد';
									showBanner('error', 'خطا: ' + (e && e.message ? e.message : 'خطای نامشخص'));
								}
							});
							tdAct.appendChild(btnOrph);
						}
					} else {
						const btn = document.createElement('button');
						btn.type = 'button';
						btn.className = 'sm-btn ' + (it.diff_state === 'missing' ? 'sm-btn-primary' : 'sm-btn-secondary') + ' sm-btn-sm';
						btn.textContent = it.diff_state === 'outdated' ? 'یکسان‌سازی' : 'همگام‌سازی';
						btn.addEventListener('click', async function () {
							if (isRunningJob || btn.disabled) return;
							btn.disabled = true;
							const origLabel = btn.textContent;
							btn.textContent = 'در حال ارسال...';
							try {
								const r = await pushSingleDiffItem(it);
								if (r.ok) {
									renderDiffAccordions();
									loadSyncLogs();
									showBanner('success', (it.title || ('#' + it.id)) + ' — ' + r.message);
								} else {
									btn.disabled = false;
									btn.textContent = origLabel;
									showBanner('error', r.message);
								}
							} catch (e) {
								btn.disabled = false;
								btn.textContent = origLabel;
								showBanner('error', 'خطا: ' + (e && e.message ? e.message : 'خطای نامشخص'));
							}
						});
						tdAct.appendChild(btn);
					}

					tr.appendChild(tdId);
					tr.appendChild(tdTitle);
					tr.appendChild(tdKey);
					tr.appendChild(tdState);
					tr.appendChild(tdReason);
					tr.appendChild(tdAct);
					tbody.appendChild(tr);
				});

				table.appendChild(tbody);
				twrap.appendChild(table);
				body.appendChild(twrap);
				if (filtered.length > 300) {
					const capNote = document.createElement('p');
					capNote.style.cssText = 'margin:8px 0 0 0;font-size:12px;color:#64748b;';
					capNote.textContent = 'نمایش ۳۰۰ مورد اول از ' + filtered.length + ' رکورد (برای مشاهده موارد خاص از کادر جستجو استفاده کنید).';
					body.appendChild(capNote);
				}
			}

			det.appendChild(body);
			diffAccordions.appendChild(det);
		});
	}

	const toggleAllDiffBtn = document.getElementById('sm-btn-toggle-all-diff');
	if (toggleAllDiffBtn && diffAccordions) {
		toggleAllDiffBtn.addEventListener('click', function () {
			const allDet = diffAccordions.querySelectorAll('details.sm-diff-accordion');
			if (!allDet.length) return;
			let anyClosed = false;
			allDet.forEach(function (d) { if (!d.open) anyClosed = true; });
			allDet.forEach(function (d) { d.open = anyClosed; });
		});
	}

	if (scanDiffBtn) {
		scanDiffBtn.addEventListener('click', function () {
			withButtonBusy(scanDiffBtn, 'در حال اسکن دو سایت...', async function () {
				if (diffAccordions) {
					diffAccordions.innerHTML = '<p style="margin:0;font-size:13px;color:#475569;">در حال دریافت اثرانگشت محتوای سایت مقصد و مقایسه هوشمند تمام بخش‌ها...</p>';
				}
				try {
					const fd = syncForm ? new FormData(syncForm) : new FormData();
					fd.append('action', 'sm_sync_diff');
					fd.append('nonce', SM_Ajax.nonce);
					fd.append('from_sync_form', '1');
					const res = await postAjax(fd, 0);
					if (!res || !res.success || !res.data) {
						const errMsg = (res && res.data && res.data.message) ? res.data.message : 'مقایسه زنده دو سایت ناموفق بود.';
						if (diffAccordions) {
							diffAccordions.innerHTML = '';
							const pErr = document.createElement('p');
							pErr.style.cssText = 'margin:0;font-size:13px;color:#b91c1c;';
							pErr.textContent = errMsg;
							diffAccordions.appendChild(pErr);
						}
						showBanner('error', errMsg);
						return;
					}
					lastDiffReport = res.data;
					updateFailedBadge(res.data.failed_count || 0);
					if (diffKpiStrip) diffKpiStrip.style.display = 'grid';
					if (diffToolbar) diffToolbar.style.display = 'flex';
					if (exportDiffBtn) exportDiffBtn.style.display = 'inline-flex';
					if (diffMetaInfo) {
						diffMetaInfo.textContent = 'مقایسه انجام شد با ' + (res.data.destination || '') + ' — زمان پاسخ: ' + (res.data.latency_ms || 0) + 'ms (' + (res.data.scanned_at || '') + ')';
					}
					renderDiffAccordions();
					const s = lastDiffReport.summary || {};
					const truncCount = s.truncated_sections || 0;
					const summaryMsg = 'مقایسه زنده تکمیل شد: ' + (s.total || 0) + ' رکورد بررسی شد (' + (s.missing || 0) + ' ناموجود، ' + (s.outdated || 0) + ' نیازمند یکسان‌سازی، ' + (s.orphans || 0) + ' اضافی در مقصد، ' + (s.synced || 0) + ' هماهنگ).';
					if (truncCount > 0) {
						showBanner('warn', summaryMsg + ' هشدار: ' + truncCount + ' بخش به سقف اسکن رسید و بررسی موارد اضافی در آن بخش‌ها برای امنیت متوقف شد.');
					} else {
						showBanner('success', summaryMsg);
					}
				} catch (err) {
					const errMsg = 'خطا در اسکن مقایسه زنده: ' + (err && err.message ? err.message : 'خطای نامشخص');
					if (diffAccordions) {
						diffAccordions.innerHTML = '';
						const pErr = document.createElement('p');
						pErr.style.cssText = 'margin:0;font-size:13px;color:#b91c1c;';
						pErr.textContent = errMsg;
						diffAccordions.appendChild(pErr);
					}
					showBanner('error', errMsg);
				}
			});
		});
	}

	if (syncAllDiffBtn) {
		syncAllDiffBtn.addEventListener('click', function () {
			if (isRunningJob || !lastDiffReport || !lastDiffReport.sections) return;
			const termTodo = [];
			const hierTodo = [];
			const otherTodo = [];
			lastDiffReport.sections.forEach(function (sec) {
				(sec.items || []).forEach(function (it) {
					if (it.diff_state === 'missing' || it.diff_state === 'outdated') {
						if (it.entity === 'term') {
							termTodo.push(it);
						} else if (it.entity === 'page' || (it.entity === 'cpt' && it.path_key)) {
							hierTodo.push(it);
						} else {
							otherTodo.push(it);
						}
					}
				});
			});
			hierTodo.sort(function (a, b) {
				const da = String(a.path_key || '').split('/').filter(Boolean).length;
				const db = String(b.path_key || '').split('/').filter(Boolean).length;
				return da - db;
			});
			runBatchDiffSync(termTodo.concat(hierTodo, otherTodo), 'همگام‌سازی سراسری تمام تفاوت‌ها');
		});
	}

	if (exportDiffBtn) {
		exportDiffBtn.addEventListener('click', function () {
			if (!lastDiffReport) return;
			const blob = new Blob([JSON.stringify(lastDiffReport, null, 2)], { type: 'application/json' });
			const url = URL.createObjectURL(blob);
			const a = document.createElement('a');
			a.href = url;
			a.download = 'site-mover-live-diff-' + Date.now() + '.json';
			document.body.appendChild(a);
			a.click();
			document.body.removeChild(a);
			setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
		});
	}

	if (diffFilterPills) {
		diffFilterPills.addEventListener('click', function (e) {
			const btn = e.target.closest('.sm-pill');
			if (!btn) return;
			diffFilterPills.querySelectorAll('.sm-pill').forEach(function (p) { p.classList.remove('is-active'); });
			btn.classList.add('is-active');
			currentDiffFilter = btn.getAttribute('data-filter') || 'all';
			renderDiffAccordions();
		});
	}

	if (diffSearchInput) {
		diffSearchInput.addEventListener('input', function () {
			currentDiffQuery = diffSearchInput.value || '';
			renderDiffAccordions();
		});
	}

	if (retryFailedBtn) {
		retryFailedBtn.addEventListener('click', function () {
			withButtonBusy(retryFailedBtn, 'در حال تلاش مجدد...', async function () {
				try {
					const fd = new FormData();
					fd.append('action', 'sm_retry_failed_sync');
					fd.append('nonce', SM_Ajax.nonce);
					const res = await postAjax(fd, 0);
					if (res && res.success && res.data) {
						updateFailedBadge(res.data.remaining || 0);
						showBanner(res.data.remaining > 0 ? 'warn' : 'success', res.data.message || 'تلاش مجدد انجام شد.');
						loadSyncLogs();
					} else {
						showBanner('error', extractErrorMessage(res, 'تلاش مجدد صف خطا ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در تلاش مجدد صف خطا: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}

	if (clearFailedBtn) {
		clearFailedBtn.addEventListener('click', function () {
			if (!window.confirm('آیا از پاک کردن کامل صف خطای همگام‌سازی مطمئن هستید؟')) {
				return;
			}
			withButtonBusy(clearFailedBtn, 'در حال پاک کردن...', async function () {
				try {
					const fd = new FormData();
					fd.append('action', 'sm_clear_failed_sync');
					fd.append('nonce', SM_Ajax.nonce);
					const res = await postAjax(fd, 0);
					if (res && res.success) {
						updateFailedBadge(0);
						showBanner('success', 'صف خطا پاک شد.');
					} else {
						showBanner('error', extractErrorMessage(res, 'پاک کردن صف خطا ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در پاک کردن صف خطا: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}

	// --- 5-Step Guided Export Wizard Controller (v6.3.0) ---
	const wizStepper = document.getElementById('sm-export-stepper');
	const wizPrevBtn = document.getElementById('sm-wiz-prev');
	const wizNextBtn = document.getElementById('sm-wiz-next');
	const wizIndicator = document.getElementById('sm-wiz-step-indicator');
	const wizReviewBox = document.getElementById('sm-export-review-summary');
	const wizRolesSkipNote = document.getElementById('sm-wiz-roles-skip-note');
	const wizCptsSkipNote = document.getElementById('sm-wiz-cpts-skip-note');
	let currentExportStep = 1;
	const totalExportSteps = 5;

	function syncWizardStep2Notes() {
		if (!exportFeaturesBox) return;
		const uCb = exportFeaturesBox.querySelector('input[value="users"]');
		const cCb = exportFeaturesBox.querySelector('input[value="custom_post_types"]');
		if (wizRolesSkipNote) wizRolesSkipNote.style.display = (uCb && !uCb.checked) ? 'block' : 'none';
		if (wizCptsSkipNote) wizCptsSkipNote.style.display = (cCb && !cCb.checked) ? 'block' : 'none';
	}

	function validateWizardStep(step) {
		if (step === 1 && exportForm) {
			if (!exportForm.querySelector('input[name="export_features[]"]:checked')) {
				showBanner('error', 'لطفاً در مرحله ۱ حداقل یک قابلیت را برای استخراج انتخاب کنید.');
				return false;
			}
		}
		if (step === 2 && exportForm) {
			const uCb = exportForm.querySelector('input[name="export_features[]"][value="users"]');
			if (uCb && uCb.checked && !exportForm.querySelector('input[name="export_roles[]"]:checked')) {
				showBanner('error', 'چون بخش «کاربران» انتخاب شده است، لطفاً حداقل یک نقش کاربری مجاز را انتخاب کنید.');
				return false;
			}
		}
		if (step === 4 && exportForm) {
			const passEl = document.getElementById('sm-export-passphrase');
			const passVal = passEl ? String(passEl.value || '') : '';
			if (passVal.length > 0 && passVal.length < 8) {
				showBanner('error', 'رمز عبور رمزنگاری بسته بکاپ باید خالی باشد یا حداقل ۸ کاراکتر داشته باشد.');
				if (passEl) passEl.focus();
				return false;
			}
			const dateFromEl = document.getElementById('sm-export-date-from');
			const dateToEl = document.getElementById('sm-export-date-to');
			const df = dateFromEl ? String(dateFromEl.value || '').trim() : '';
			const dt = dateToEl ? String(dateToEl.value || '').trim() : '';
			if (df && dt && df > dt) {
				showBanner('error', 'تاریخ شروع بازه استخراج نمی‌تواند بعد از تاریخ پایان باشد.');
				if (dateFromEl) dateFromEl.focus();
				return false;
			}
		}
		return true;
	}

	function renderExportReviewSummary() {
		if (!wizReviewBox || !exportForm) return;
		const selFeats = Array.from(exportForm.querySelectorAll('input[name="export_features[]"]:checked')).map(function (cb) {
			const sp = cb.parentElement ? cb.parentElement.querySelector('span') : null;
			return sp ? sp.textContent.trim() : cb.value;
		});
		const uFeatChecked = !!(exportForm.querySelector('input[name="export_features[]"][value="users"]:checked'));
		const cptFeatChecked = !!(exportForm.querySelector('input[name="export_features[]"][value="custom_post_types"]:checked'));
		const selRoles = uFeatChecked ? Array.from(exportForm.querySelectorAll('input[name="export_roles[]"]:checked')).map(function (cb) { return cb.value; }) : [];
		const selCpts = cptFeatChecked ? Array.from(exportForm.querySelectorAll('input[name="export_cpts[]"]:checked')).map(function (cb) { return cb.value; }) : [];
		const customMetaOn = !!(customMetaToggle && customMetaToggle.checked);
		const customMetaCount = customMetaOn ? exportForm.querySelectorAll('#sm-meta-accordions input[type="checkbox"]:checked:not(:disabled)').length : 0;
		const expLabelEl = document.getElementById('sm-export-label');
		const pubOnlyEl = document.getElementById('sm-export-published-only');
		const empTermsEl = document.getElementById('sm-export-empty-terms');
		const dateFromEl = document.getElementById('sm-export-date-from');
		const dateToEl = document.getElementById('sm-export-date-to');
		const passEl = document.getElementById('sm-export-passphrase');
		const anonEl = document.getElementById('sm-export-anonymize');
		const ordStatuses = Array.from(exportForm.querySelectorAll('input[name="export_order_statuses[]"]:checked')).map(function (cb) { return cb.value; });
		const dateRangeStr = ((dateFromEl && dateFromEl.value) || (dateToEl && dateToEl.value))
			? ((dateFromEl && dateFromEl.value ? dateFromEl.value : 'ابتدا') + ' تا ' + (dateToEl && dateToEl.value ? dateToEl.value : 'امروز'))
			: 'همه تاریخ‌ها (بدون محدودیت)';

		const rows = [
			{ k: 'قابلیت‌های انتخاب‌شده (' + selFeats.length + ')', v: selFeats.length ? selFeats.join('، ') : 'هیچ‌کدام' },
			{ k: 'نقش‌های کاربری مجاز', v: selRoles.length ? selRoles.join(', ') : 'استخراج کاربر غیرفعال / بدون نقش' },
			{ k: 'پست‌تایپ‌های سفارشی (CPT)', v: selCpts.length ? selCpts.join(', ') : 'بدون CPT انتخاب‌شده' },
			{ k: 'متادیتای سفارشی', v: customMetaOn ? ('فعال (' + customMetaCount + ' کلید انتخاب‌شده)') : 'حالت استاندارد و فوق‌سبک (پیشنهادی)' },
			{ k: 'فیلتر محتوا، تاریخ و سفارش', v: ((pubOnlyEl && pubOnlyEl.checked) ? 'فقط منتشرشده' : 'همه وضعیت‌ها') + ' | بازه: ' + dateRangeStr + (ordStatuses.length ? (' | سفارش‌ها: ' + ordStatuses.join(', ')) : '') + ' | ' + ((empTermsEl && empTermsEl.checked) ? 'شامل دسته‌های خالی' : 'فقط دسته‌های دارای رکورد') },
			{ k: 'امنیت و حریم خصوصی', v: ((passEl && passEl.value.length >= 8) ? 'رمزنگاری AES-256-GCM فعال' : 'بدون رمزنگاری') + ' | ' + ((anonEl && anonEl.checked) ? 'ناشناس‌سازی PII فعال' : 'اطلاعات واقعی') },
			{ k: 'برچسب نام فایل بکاپ', v: (expLabelEl && expLabelEl.value.trim()) ? expLabelEl.value.trim() : 'پیش‌فرض خودکار (تاریخ و ساعت)' }
		];

		wizReviewBox.innerHTML = '';
		rows.forEach(function (r) {
			const card = document.createElement('div');
			card.className = 'sm-review-item';
			const lbl = document.createElement('span');
			lbl.className = 'sm-review-k';
			lbl.textContent = r.k;
			const val = document.createElement('strong');
			val.className = 'sm-review-v';
			val.textContent = r.v;
			card.appendChild(lbl);
			card.appendChild(val);
			wizReviewBox.appendChild(card);
		});
	}

	function goToExportStep(targetStep) {
		const next = Math.max(1, Math.min(totalExportSteps, Number(targetStep) || 1));
		if (next > currentExportStep) {
			for (let s = currentExportStep; s < next; s++) {
				if (!validateWizardStep(s)) return;
			}
		}
		currentExportStep = next;
		const faNums = ['۰', '۱', '۲', '۳', '۴', '۵'];
		if (wizIndicator) wizIndicator.textContent = 'مرحله ' + (faNums[currentExportStep] || currentExportStep) + ' از ۵';
		if (wizStepper) {
			wizStepper.querySelectorAll('.sm-wiz-step').forEach(function (btn) {
				const sn = parseInt(btn.getAttribute('data-step'), 10);
				btn.classList.toggle('is-active', sn === currentExportStep);
				btn.classList.toggle('is-done', sn < currentExportStep);
			});
		}
		if (exportForm) {
			exportForm.querySelectorAll('.sm-wiz-panel').forEach(function (panel) {
				const pn = parseInt(panel.getAttribute('data-step-panel'), 10);
				panel.classList.toggle('is-active', pn === currentExportStep);
			});
		}
		if (wizPrevBtn) wizPrevBtn.style.visibility = currentExportStep > 1 ? 'visible' : 'hidden';
		if (wizNextBtn) wizNextBtn.style.display = currentExportStep < totalExportSteps ? 'inline-flex' : 'none';
		if (currentExportStep === 2) syncWizardStep2Notes();
		if (currentExportStep === 5) renderExportReviewSummary();
	}

	if (wizStepper) {
		wizStepper.addEventListener('click', function (e) {
			if (isRunningJob) return;
			const btn = e.target.closest('.sm-wiz-step');
			if (!btn || btn.disabled) return;
			goToExportStep(parseInt(btn.getAttribute('data-step'), 10));
		});
	}
	if (wizPrevBtn) {
		wizPrevBtn.addEventListener('click', function () {
			if (isRunningJob) return;
			goToExportStep(currentExportStep - 1);
		});
	}
	if (wizNextBtn) {
		wizNextBtn.addEventListener('click', function () {
			if (isRunningJob) return;
			goToExportStep(currentExportStep + 1);
		});
	}

	// Quick Presets in Step 1
	const presetMap = {
		full_store: ['products', 'orders', 'guest_orders', 'gateway_tracking_meta', 'order_notes', 'refunds', 'users', 'hashed_passwords', 'coupons', 'reviews', 'wallet', 'posts', 'pages', 'post_comments', 'custom_post_types', 'taxonomies', 'nav_menus', 'original_media', 'seo_meta', 'audit_verification'],
		catalog_only: ['products', 'taxonomies', 'original_media', 'seo_meta', 'audit_verification'],
		customers_orders: ['users', 'hashed_passwords', 'orders', 'guest_orders', 'gateway_tracking_meta', 'order_notes', 'refunds', 'coupons', 'wallet', 'audit_verification'],
		content_only: ['posts', 'pages', 'post_comments', 'custom_post_types', 'taxonomies', 'nav_menus', 'original_media', 'seo_meta', 'audit_verification']
	};
	document.querySelectorAll('.sm-preset-btn').forEach(function (pbtn) {
		pbtn.addEventListener('click', function () {
			const key = pbtn.getAttribute('data-preset');
			const allowed = presetMap[key] || [];
			if (!exportFeaturesBox) return;
			document.querySelectorAll('.sm-preset-btn').forEach(function (b) { b.classList.remove('is-active'); });
			pbtn.classList.add('is-active');
			exportFeaturesBox.querySelectorAll('input[type="checkbox"]').forEach(function (cb) {
				cb.checked = allowed.indexOf(cb.value) !== -1;
			});
			exportFeaturesBox.dispatchEvent(new Event('change', { bubbles: true }));
			syncWizardStep2Notes();
			showToast('success', 'الگوی «' + pbtn.textContent.trim() + '» اعمال شد.');
		});
	});

	if (exportFeaturesBox) {
		exportFeaturesBox.addEventListener('change', function (e) {
			if (e.isTrusted) {
				document.querySelectorAll('.sm-preset-btn').forEach(function (b) { b.classList.remove('is-active'); });
			}
			syncWizardStep2Notes();
		});
	}

	if (exportForm) {
		exportForm.addEventListener('keydown', function (e) {
			if (e.key === 'Enter' && currentExportStep < totalExportSteps && e.target && e.target.tagName === 'INPUT') {
				e.preventDefault();
				if (e.target.id === 'sm-export-label') {
					goToExportStep(5);
				}
			}
		});
	}

	// =========================================================================
	// v7.0.0 CONTROLLERS: Diagnostics, HTML Certificate, Profiles, Multi-Target,
	// Redirects Exporter, History & Safe Rollback, Scheduler & Notifications
	// =========================================================================

	// 1. Copy System Diagnostics Report (Tab 1)
	const copyDiagBtn = document.getElementById('sm-btn-copy-diagnostics');
	const diagTextarea = document.getElementById('sm-diagnostics-text');
	if (copyDiagBtn && diagTextarea) {
		copyDiagBtn.addEventListener('click', async function () {
			const ok = await copyTextSafe(diagTextarea.value || '');
			if (ok) {
				showToast('success', 'گزارش کامل تشخیص سیستم در کلیپ‌بورد کپی شد.');
			} else {
				showToast('warn', 'مرورگر اجازه کپی خودکار را نداد.');
			}
		});
	}

	// 2. Toggle Export Encryption Passphrase Visibility
	const toggleExpPassBtn = document.getElementById('sm-btn-toggle-exp-pass');
	const expPassInput = document.getElementById('sm-export-passphrase');
	if (toggleExpPassBtn && expPassInput) {
		toggleExpPassBtn.addEventListener('click', function () {
			const isPwd = expPassInput.type === 'password';
			expPassInput.type = isPwd ? 'text' : 'password';
			toggleExpPassBtn.textContent = isPwd ? 'مخفی' : 'نمایش';
		});
	}

	// 3. Printable RTL HTML Audit Certificate Download
	const htmlDownloadBtn = document.getElementById('sm-btn-download-html');
	if (htmlDownloadBtn) {
		htmlDownloadBtn.addEventListener('click', function () {
			if (!lastReportJson) {
				showToast('warn', 'هنوز گزارشی برای ساخت گواهی HTML ثبت نشده است.');
				return;
			}
			withButtonBusy(htmlDownloadBtn, 'در حال ساخت گواهی...', async function () {
				try {
					const fd = new FormData();
					fd.append('action', 'sm_build_html_report');
					fd.append('nonce', SM_Ajax.nonce);
					fd.append('report_json', JSON.stringify(lastReportJson));
					const res = await postAjax(fd, 0);
					if (res && res.success && res.data && res.data.html) {
						triggerTextDownload(res.data.filename || 'site-mover-audit.html', res.data.html, 'text/html;charset=utf-8');
						showToast('success', 'گواهی چاپی ممیزی (HTML) با موفقیت دانلود شد.');
					} else {
						showBanner('error', extractErrorMessage(res, 'ساخت گواهی HTML ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در ساخت گواهی HTML: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}

	// 4. Download 301 Redirects Map (Post-Import or History)
	async function downloadRedirectsRequest(format, runId, redirectsList) {
		try {
			const fd = new FormData();
			fd.append('action', 'sm_download_redirects');
			fd.append('nonce', SM_Ajax.nonce);
			fd.append('format', format || 'redirection_json');
			if (runId) {
				fd.append('run_id', runId);
			} else if (Array.isArray(redirectsList)) {
				fd.append('redirects_json', JSON.stringify(redirectsList));
			}
			const res = await postAjax(fd, 0);
			if (res && res.success && res.data && res.data.content) {
				triggerTextDownload(res.data.filename || 'redirects.json', res.data.content, res.data.mime || 'text/plain;charset=utf-8');
				showToast('success', 'فایل نقشه ریدایرکت ۳۰۱ (' + (res.data.count || 0) + ' قانون) دانلود شد.');
			} else {
				showBanner('error', extractErrorMessage(res, 'دانلود نقشه ریدایرکت ناموفق بود.'));
			}
		} catch (err) {
			showBanner('error', 'خطا در دانلود نقشه ریدایرکت: ' + (err && err.message ? err.message : 'خطای نامشخص'));
		}
	}

	const dlRedirectsBtn = document.getElementById('sm-btn-download-redirects');
	const redirectFmtSel = document.getElementById('sm-redirect-format');
	if (dlRedirectsBtn) {
		dlRedirectsBtn.addEventListener('click', function () {
			withButtonBusy(dlRedirectsBtn, 'در حال آماده‌سازی...', async function () {
				await downloadRedirectsRequest(redirectFmtSel ? redirectFmtSel.value : 'redirection_json', '', lastImportRedirects);
			});
		});
	}

	// 5. Reusable Export Profiles CRUD (Tab 2)
	const profileSel = document.getElementById('sm-profile-select');
	const schedProfileSel = document.getElementById('sm-sched-profile');
	const profileNameInp = document.getElementById('sm-profile-name');
	const saveProfileBtn = document.getElementById('sm-btn-save-profile');
	const applyProfileBtn = document.getElementById('sm-btn-apply-profile');
	const delProfileBtn = document.getElementById('sm-btn-delete-profile');
	let cachedProfiles = {};

	function refreshProfileSelects(list) {
		cachedProfiles = {};
		(list || []).forEach(function (p) { cachedProfiles[p.slug] = p; });
		[profileSel, schedProfileSel].forEach(function (sel) {
			if (!sel) return;
			const cur = sel.value;
			const firstTxt = sel.options.length ? sel.options[0].textContent : '— انتخاب —';
			sel.innerHTML = '';
			const defOpt = document.createElement('option');
			defOpt.value = '';
			defOpt.textContent = firstTxt;
			sel.appendChild(defOpt);
			(list || []).forEach(function (p) {
				const o = document.createElement('option');
				o.value = p.slug;
				o.textContent = p.name;
				sel.appendChild(o);
			});
			if (cur && cachedProfiles[cur]) sel.value = cur;
		});
	}

	async function loadProfilesCache() {
		if (!profileSel) return;
		try {
			const fd = new FormData();
			fd.append('action', 'sm_list_profiles');
			fd.append('nonce', SM_Ajax.nonce);
			const res = await postAjax(fd, 0);
			if (res && res.success && res.data && Array.isArray(res.data.profiles)) {
				refreshProfileSelects(res.data.profiles);
			}
		} catch (e) {}
	}
	if (typeof SM_Ajax !== 'undefined' && Array.isArray(SM_Ajax.profiles)) {
		refreshProfileSelects(SM_Ajax.profiles);
	} else {
		loadProfilesCache();
	}

	if (saveProfileBtn && exportForm) {
		saveProfileBtn.addEventListener('click', function () {
			const pname = profileNameInp ? profileNameInp.value.trim() : '';
			if (!pname) {
				showToast('warn', 'لطفاً ابتدا نامی برای پروفایل وارد کنید.');
				if (profileNameInp) profileNameInp.focus();
				return;
			}
			withButtonBusy(saveProfileBtn, 'در حال ذخیره...', async function () {
				try {
					const fd = new FormData(exportForm);
					fd.append('action', 'sm_save_profile');
					fd.append('nonce', SM_Ajax.nonce);
					fd.append('profile_name', pname);
					const res = await postAjax(fd, 0);
					if (res && res.success && res.data) {
						refreshProfileSelects(res.data.profiles || []);
						if (profileSel && res.data.profile) profileSel.value = res.data.profile.slug;
						if (profileNameInp) profileNameInp.value = '';
						showToast('success', 'پروفایل «' + pname + '» با موفقیت ذخیره شد.');
					} else {
						showBanner('error', extractErrorMessage(res, 'ذخیره پروفایل ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در ذخیره پروفایل: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}

	if (applyProfileBtn && profileSel && exportForm) {
		applyProfileBtn.addEventListener('click', function () {
			const slug = profileSel.value;
			const prof = cachedProfiles[slug];
			if (!prof || !prof.config) {
				showToast('warn', 'ابتدا یک پروفایل ذخیره‌شده را از لیست انتخاب کنید.');
				return;
			}
			const cfg = prof.config;
			const feats = cfg.features || [];
			if (exportFeaturesBox) {
				exportFeaturesBox.querySelectorAll('input[name="export_features[]"]').forEach(function (cb) {
					cb.checked = feats.indexOf(cb.value) !== -1;
				});
			}
			const roles = cfg.allowed_roles || ['customer'];
			exportForm.querySelectorAll('input[name="export_roles[]"]:not(:disabled)').forEach(function (cb) {
				cb.checked = roles.indexOf(cb.value) !== -1;
			});
			const cpts = cfg.selected_cpts || [];
			exportForm.querySelectorAll('input[name="export_cpts[]"]').forEach(function (cb) {
				cb.checked = cpts.indexOf(cb.value) !== -1;
			});
			const setVal = function (id, v) { const el = document.getElementById(id); if (el) el.value = v || ''; };
			const setChk = function (id, b) { const el = document.getElementById(id); if (el) el.checked = !!b; };
			setVal('sm-export-label', cfg.export_label);
			setVal('sm-export-date-from', cfg.export_date_from);
			setVal('sm-export-date-to', cfg.export_date_to);
			setChk('sm-export-published-only', cfg.export_published_only);
			setChk('sm-export-empty-terms', cfg.export_empty_terms);
			setChk('sm-export-anonymize', cfg.anonymize_pii);
			if (customMetaToggle && metaScannerPanel) {
				const cmOn = !!cfg.enable_custom_meta;
				customMetaToggle.checked = cmOn;
				metaScannerPanel.style.display = cmOn ? 'block' : 'none';
				if (cmOn) {
					if (metaScannedOnce) {
						applyCustomMetaSelections(cfg);
						pendingProfileMetaConfig = null;
					} else {
						pendingProfileMetaConfig = cfg;
						scanMetaKeys();
					}
				} else {
					pendingProfileMetaConfig = null;
					if (metaAccordions) {
						metaAccordions.querySelectorAll('input[type="checkbox"]:not(:disabled)').forEach(function (cb) { cb.checked = false; });
						metaAccordions.querySelectorAll('.sm-accordion').forEach(function (acc) { updateSectionSelectedBadge(acc); });
					}
				}
			}
			const osts = cfg.export_order_statuses || [];
			exportForm.querySelectorAll('input[name="export_order_statuses[]"]').forEach(function (cb) {
				cb.checked = osts.indexOf(cb.value) !== -1;
			});
			syncMetaAccordionsWithFeatures();
			syncWizardStep2Notes();
			showToast('success', 'تنظیمات پروفایل «' + prof.name + '» روی ویزارد اعمال شد.');
		});
	}

	if (delProfileBtn && profileSel) {
		delProfileBtn.addEventListener('click', function () {
			const slug = profileSel.value;
			if (!slug) {
				showToast('warn', 'پروفایلی برای حذف انتخاب نشده است.');
				return;
			}
			if (!window.confirm('آیا از حذف این پروفایل مطمئن هستید؟')) return;
			withButtonBusy(delProfileBtn, 'حذف...', async function () {
				try {
					const fd = new FormData();
					fd.append('action', 'sm_delete_profile');
					fd.append('nonce', SM_Ajax.nonce);
					fd.append('slug', slug);
					const res = await postAjax(fd, 0);
					if (res && res.success && res.data) {
						refreshProfileSelects(res.data.profiles || []);
						showToast('success', 'پروفایل با موفقیت حذف شد.');
					} else {
						showBanner('error', extractErrorMessage(res, 'حذف پروفایل ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در حذف پروفایل: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}

	// 6. Multi-Target Live Sync Profiles (Tab 5)
	const syncTargetSel = document.getElementById('sm-sync-target-select');
	const syncTargetLbl = document.getElementById('sm-sync-target-label');
	const saveTargetBtn = document.getElementById('sm-btn-save-target');
	const activateTargetBtn = document.getElementById('sm-btn-activate-target');
	const delTargetBtn = document.getElementById('sm-btn-delete-target');

	function refreshSyncTargetSelect(targets, activeId) {
		if (!syncTargetSel) return;
		syncTargetSel.innerHTML = '';
		const defOpt = document.createElement('option');
		defOpt.value = '';
		defOpt.textContent = '— انتخاب مقصد ذخیره‌شده —';
		syncTargetSel.appendChild(defOpt);
		(targets || []).forEach(function (t) {
			const o = document.createElement('option');
			o.value = t.id;
			o.textContent = t.label + ' (' + String(t.remote_url || '').replace(/^https?:\/\//i, '') + ')';
			syncTargetSel.appendChild(o);
		});
		if (activeId) syncTargetSel.value = activeId;
	}

	if (saveTargetBtn && syncForm) {
		saveTargetBtn.addEventListener('click', function () {
			const lbl = syncTargetLbl ? syncTargetLbl.value.trim() : '';
			if (!lbl) {
				showToast('warn', 'نام مقصد را وارد کنید (مثلاً Staging یا سایت اصلی جدید).');
				if (syncTargetLbl) syncTargetLbl.focus();
				return;
			}
			withButtonBusy(saveTargetBtn, 'در حال ذخیره...', async function () {
				try {
					const fd = new FormData(syncForm);
					fd.append('action', 'sm_save_sync_target');
					fd.append('nonce', SM_Ajax.nonce);
					fd.append('target_label', lbl);
					const res = await postAjax(fd, 0);
					if (res && res.success && res.data) {
						refreshSyncTargetSelect(res.data.targets || [], res.data.target ? res.data.target.id : '');
						if (syncTargetLbl) syncTargetLbl.value = '';
						showToast('success', 'مقصد «' + lbl + '» ذخیره شد.');
					} else {
						showBanner('error', extractErrorMessage(res, 'ذخیره مقصد ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در ذخیره مقصد: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}

	if (activateTargetBtn && syncTargetSel && syncForm) {
		activateTargetBtn.addEventListener('click', function () {
			const tid = syncTargetSel.value;
			if (!tid) {
				showToast('warn', 'ابتدا یک مقصد را از لیست انتخاب کنید.');
				return;
			}
			withButtonBusy(activateTargetBtn, 'در حال سوییچ...', async function () {
				try {
					const fd = new FormData();
					fd.append('action', 'sm_activate_sync_target');
					fd.append('nonce', SM_Ajax.nonce);
					fd.append('target_id', tid);
					const res = await postAjax(fd, 0);
					if (res && res.success && res.data && res.data.settings) {
						const s = res.data.settings;
						const rInp = document.getElementById('sm-sync-remote-url');
						if (rInp) rInp.value = s.remote_url || '';
						if (syncSecretInput) syncSecretInput.value = s.shared_secret || '';
						const sslCb = syncForm.querySelector('input[name="ssl_verify"]');
						if (sslCb) sslCb.checked = !!s.ssl_verify;
						const locCb = syncForm.querySelector('input[name="allow_local_sync"]');
						if (locCb) locCb.checked = !!s.allow_local_sync;
						const pubCb = syncForm.querySelector('input[name="published_only"]');
						if (pubCb) pubCb.checked = !!s.published_only;
						clearDiffResults();
						updateSyncModeUI();
						markSyncDirty(false);
						showBanner('success', 'اتصال زنده به مقصد «' + (res.data.target ? res.data.target.label : tid) + '» سوییچ و ذخیره شد.');
					} else {
						showBanner('error', extractErrorMessage(res, 'سوییچ به مقصد ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در سوییچ به مقصد: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}

	if (delTargetBtn && syncTargetSel) {
		delTargetBtn.addEventListener('click', function () {
			const tid = syncTargetSel.value;
			if (!tid) return;
			if (!window.confirm('آیا از حذف این پروفایل مقصد مطمئن هستید؟')) return;
			withButtonBusy(delTargetBtn, 'حذف...', async function () {
				try {
					const fd = new FormData();
					fd.append('action', 'sm_delete_sync_target');
					fd.append('nonce', SM_Ajax.nonce);
					fd.append('target_id', tid);
					const res = await postAjax(fd, 0);
					if (res && res.success && res.data) {
						refreshSyncTargetSelect(res.data.targets || [], '');
						showToast('success', 'پروفایل مقصد حذف شد.');
					} else {
						showBanner('error', extractErrorMessage(res, 'حذف پروفایل مقصد ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در حذف پروفایل مقصد: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}

	// 7. History, Safe 1-Click Rollback, Scheduler & Notifications (Tab 6)
	const historyContainer = document.getElementById('sm-history-container');
	const refreshHistoryBtn = document.getElementById('sm-btn-refresh-history');
	const clearHistoryBtn = document.getElementById('sm-btn-clear-history');
	const schedLastInfo = document.getElementById('sm-sched-last-info');

	function renderHistory(history, journalsMap) {
		if (!historyContainer) return;
		if (!history || !history.length) {
			historyContainer.innerHTML = '<p style="margin:0;font-size:13px;color:#64748b;">هنوز هیچ عملیات مهاجرت یا بکاپی ثبت نشده است.</p>';
			return;
		}
		const typeMap = {
			export: 'استخراج (Export)',
			import: 'درون‌ریزی واقعی',
			dry_run: 'شبیه‌سازی (Dry-Run)',
			scheduled_export: 'بکاپ زمان‌بندی‌شده',
			rollback: 'بازگردانی (Rollback)',
			backup_sent: 'ارسال بکاپ به مقصد',
			backup_received: 'دریافت بکاپ از مبدا'
		};
		const wrap = document.createElement('div');
		wrap.className = 'sm-table-wrap';
		const table = document.createElement('table');
		table.className = 'sm-table';
		table.innerHTML = '<thead><tr><th>زمان (UTC)</th><th>نوع</th><th>کاربر / مدت</th><th>امتیاز</th><th>خلاصه</th><th>عملیات</th></tr></thead>';
		const tbody = document.createElement('tbody');

		history.forEach(function (row) {
			const tr = document.createElement('tr');

			const tdTime = document.createElement('td');
			tdTime.style.cssText = 'direction:ltr;text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;';
			tdTime.textContent = row.time || '';

			const tdType = document.createElement('td');
			const tb = document.createElement('span');
			tb.className = 'sm-badge' + (row.status === 'success' ? ' sm-badge-core' : '');
			tb.textContent = typeMap[row.type] || row.type;
			tdType.appendChild(tb);

			const tdMeta = document.createElement('td');
			tdMeta.style.fontSize = '12px';
			tdMeta.textContent = (row.actor || 'system') + (row.duration_sec ? (' (' + row.duration_sec + 's)') : '');

			const tdScore = document.createElement('td');
			if (row.integrity_score !== null && row.integrity_score !== undefined) {
				const sc = Number(row.integrity_score);
				const sb = document.createElement('span');
				sb.className = 'sm-score-badge' + (sc < 75 ? ' is-low' : (sc < 95 ? ' is-warn' : ''));
				sb.textContent = sc + '٪';
				tdScore.appendChild(sb);
			} else {
				tdScore.textContent = '—';
			}

			const tdSum = document.createElement('td');
			tdSum.style.fontSize = '12.5px';
			tdSum.textContent = row.summary || '';

			const tdAct = document.createElement('td');
			const grp = document.createElement('div');
			grp.className = 'sm-btn-group';

			if (row.redirect_count > 0) {
				const btnRed = document.createElement('button');
				btnRed.type = 'button';
				btnRed.className = 'sm-btn sm-btn-secondary sm-btn-sm';
				btnRed.textContent = 'ریدایرکت ۳۰۱ (' + row.redirect_count + ')';
				btnRed.addEventListener('click', function () {
					withButtonBusy(btnRed, 'دانلود...', async function () {
						await downloadRedirectsRequest('redirection_json', row.id, null);
					});
				});
				grp.appendChild(btnRed);
			}

			const jInfo = row.journal_id && journalsMap ? journalsMap[row.journal_id] : null;
			if (jInfo && !jInfo.rolled_back && jInfo.total_items > 0) {
				const btnRb = document.createElement('button');
				btnRb.type = 'button';
				btnRb.className = 'sm-btn sm-btn-danger sm-btn-sm';
				btnRb.textContent = 'بازگردانی ایمن (' + jInfo.total_items + ')';
				btnRb.addEventListener('click', function () {
					if (!window.confirm('آیا مطمئن هستید؟ این عملیات فقط ' + jInfo.total_items + ' رکورد جدیداً ایجادشده در این درون‌ریزی را حذف می‌کند و به محتوای قبلی یا ادمین‌ها دست نمی‌زند.')) {
						return;
					}
					withButtonBusy(btnRb, 'در حال بازگردانی...', async function () {
						try {
							const fd = new FormData();
							fd.append('action', 'sm_execute_rollback');
							fd.append('nonce', SM_Ajax.nonce);
							fd.append('journal_id', row.journal_id);
							const res = await postAjax(fd, 0);
							if (res && res.success) {
								showBanner('success', (res.data && res.data.message) ? res.data.message : 'بازگردانی با موفقیت انجام شد.');
								setLog(res.data, true);
								loadHistory();
							} else {
								showBanner('error', extractErrorMessage(res, 'بازگردانی ناموفق بود.'));
							}
						} catch (err) {
							showBanner('error', 'خطا در بازگردانی: ' + (err && err.message ? err.message : 'خطای نامشخص'));
						}
					});
				});
				grp.appendChild(btnRb);
			} else if (jInfo && jInfo.rolled_back) {
				const rbTag = document.createElement('span');
				rbTag.className = 'sm-badge';
				rbTag.textContent = 'بازگردانی‌شده';
				grp.appendChild(rbTag);
			}

			tdAct.appendChild(grp);
			tr.appendChild(tdTime);
			tr.appendChild(tdType);
			tr.appendChild(tdMeta);
			tr.appendChild(tdScore);
			tr.appendChild(tdSum);
			tr.appendChild(tdAct);
			tbody.appendChild(tr);
		});

		table.appendChild(tbody);
		wrap.appendChild(table);
		historyContainer.innerHTML = '';
		historyContainer.appendChild(wrap);
	}

	async function loadHistory() {
		if (!historyContainer) return false;
		try {
			const fd = new FormData();
			fd.append('action', 'sm_get_history');
			fd.append('nonce', SM_Ajax.nonce);
			const res = await postAjax(fd, 0);
			if (res && res.success && res.data) {
				renderHistory(res.data.history || [], res.data.journals || {});
				if (schedLastInfo && res.data.schedule && res.data.schedule.last_run_at) {
					schedLastInfo.textContent = 'آخرین اجرا: ' + res.data.schedule.last_run_at + ' — وضعیت: ' + (res.data.schedule.last_run_status || '') + (res.data.schedule.last_run_file ? (' (' + res.data.schedule.last_run_file + ')') : '');
				}
				return true;
			}
			return false;
		} catch (e) {
			return false;
		}
	}
	loadHistory();

	if (refreshHistoryBtn) {
		refreshHistoryBtn.addEventListener('click', function () {
			withButtonBusy(refreshHistoryBtn, 'بروزرسانی...', async function () {
				const ok = await loadHistory();
				if (ok) {
					showToast('success', 'تاریخچه مهاجرت‌ها به‌روز شد.');
				} else {
					showToast('error', 'بروزرسانی تاریخچه ناموفق بود.');
				}
			});
		});
	}

	if (clearHistoryBtn) {
		clearHistoryBtn.addEventListener('click', function () {
			if (!window.confirm('آیا از پاک کردن گزارش تاریخچه مهاجرت‌ها مطمئن هستید؟')) return;
			withButtonBusy(clearHistoryBtn, 'پاک کردن...', async function () {
				try {
					const fd = new FormData();
					fd.append('action', 'sm_clear_history');
					fd.append('nonce', SM_Ajax.nonce);
					const res = await postAjax(fd, 0);
					if (res && res.success) {
						renderHistory([], {});
						showToast('success', 'تاریخچه پاک شد.');
					} else {
						showBanner('error', extractErrorMessage(res, 'پاک کردن تاریخچه ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در پاک کردن تاریخچه: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}

	// Schedule Form & Run Now
	const scheduleForm = document.getElementById('sm-schedule-form');
	const saveSchedBtn = document.getElementById('sm-btn-save-schedule');
	const runSchedNowBtn = document.getElementById('sm-btn-run-schedule-now');
	if (scheduleForm) {
		scheduleForm.addEventListener('submit', function (e) {
			e.preventDefault();
			withButtonBusy(saveSchedBtn, 'در حال ذخیره...', async function () {
				try {
					const fd = new FormData(scheduleForm);
					fd.append('action', 'sm_save_schedule_settings');
					fd.append('nonce', SM_Ajax.nonce);
					const res = await postAjax(fd, 0);
					if (res && res.success) {
						showBanner('success', (res.data && res.data.message) ? res.data.message : 'زمان‌بندی ذخیره شد.');
					} else {
						showBanner('error', extractErrorMessage(res, 'ذخیره زمان‌بندی ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در ذخیره زمان‌بندی: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}
	if (runSchedNowBtn) {
		runSchedNowBtn.addEventListener('click', function () {
			withButtonBusy(runSchedNowBtn, 'در حال اجرای بکاپ...', async function () {
				try {
					const fd = new FormData();
					fd.append('action', 'sm_run_scheduled_export_now');
					fd.append('nonce', SM_Ajax.nonce);
					const res = await postAjax(fd, 0);
					if (res && res.success) {
						showBanner('success', (res.data && res.data.message) ? res.data.message : 'بکاپ زمان‌بندی‌شده اجرا شد.');
						loadHistory();
						loadArchives();
					} else {
						showBanner('error', extractErrorMessage(res, 'اجرای بکاپ زمان‌بندی‌شده ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در اجرای بکاپ زمان‌بندی‌شده: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}

	// Notifications Form & Test Alert
	const notifyForm = document.getElementById('sm-notify-form');
	const saveNotifyBtn = document.getElementById('sm-btn-save-notify');
	const testNotifyBtn = document.getElementById('sm-btn-test-notify');
	if (notifyForm) {
		notifyForm.addEventListener('submit', function (e) {
			e.preventDefault();
			withButtonBusy(saveNotifyBtn, 'در حال ذخیره...', async function () {
				try {
					const fd = new FormData(notifyForm);
					fd.append('action', 'sm_save_notification_settings');
					fd.append('nonce', SM_Ajax.nonce);
					const res = await postAjax(fd, 0);
					if (res && res.success) {
						showBanner('success', (res.data && res.data.message) ? res.data.message : 'تنظیمات اعلان‌ها ذخیره شد.');
					} else {
						showBanner('error', extractErrorMessage(res, 'ذخیره اعلان‌ها ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در ذخیره اعلان‌ها: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}
	if (testNotifyBtn && notifyForm) {
		testNotifyBtn.addEventListener('click', function () {
			withButtonBusy(testNotifyBtn, 'در حال ارسال...', async function () {
				try {
					const fd = new FormData(notifyForm);
					fd.append('action', 'sm_test_notification');
					fd.append('nonce', SM_Ajax.nonce);
					const res = await postAjax(fd, 0);
					if (res && res.success) {
						showBanner('success', (res.data && res.data.message) ? res.data.message : 'اعلان آزمایشی ارسال شد.');
					} else {
						showBanner('error', extractErrorMessage(res, 'ارسال اعلان آزمایشی ناموفق بود.'));
					}
				} catch (err) {
					showBanner('error', 'خطا در ارسال اعلان آزمایشی: ' + (err && err.message ? err.message : 'خطای نامشخص'));
				}
			});
		});
	}

	// 8. Send Backup to Destination Modal Controller
	const sendModal = document.getElementById('sm-send-backup-modal');
	const sendFileScope = document.getElementById('sm-send-file-scope');
	const sendFileName = document.getElementById('sm-send-file-name');
	const sendFileSize = document.getElementById('sm-send-file-size');
	const sendTargetSel = document.getElementById('sm-send-target-select');
	const sendCustomFields = document.getElementById('sm-send-custom-fields');
	const sendRemoteUrl = document.getElementById('sm-send-remote-url');
	const sendSecretInput = document.getElementById('sm-send-secret');
	const sendToggleSecretBtn = document.getElementById('sm-btn-toggle-send-secret');
	const sendSslVerifyCb = document.getElementById('sm-send-ssl-verify');
	const sendAllowLocalCb = document.getElementById('sm-send-allow-local');
	const sendChunkSizeSel = document.getElementById('sm-send-chunk-size');
	const sendPingBtn = document.getElementById('sm-btn-ping-send-target');
	const sendStartBtn = document.getElementById('sm-btn-start-send-backup');
	const sendCancelBtn = document.getElementById('sm-btn-cancel-send-backup');
	const sendCloseBtn = document.getElementById('sm-btn-close-send-modal');
	const sendXBtn = document.getElementById('sm-btn-x-send-modal');
	const sendStatusWrap = document.getElementById('sm-send-status-wrap');
	const sendStatusBanner = document.getElementById('sm-send-status-banner');
	const sendProgressBar = document.getElementById('sm-send-progress-bar');
	const sendStatusText = document.getElementById('sm-send-status-text');

	let sendContext = null;
	let sendInFlight = false;
	let sendCancelFlag = false;
	let activeSendSessionId = '';

	function formatMb(bytes) {
		return (Math.max(0, Number(bytes) || 0) / 1048576).toFixed(2) + ' MB';
	}

	function setSendStatus(type, msg, pct, detail) {
		if (sendStatusWrap) sendStatusWrap.style.display = 'block';
		if (sendStatusBanner) {
			sendStatusBanner.className = 'sm-banner is-' + (type || 'success');
			sendStatusBanner.textContent = msg || '';
			sendStatusBanner.style.display = msg ? 'flex' : 'none';
		}
		if (sendProgressBar && typeof pct === 'number') {
			sendProgressBar.style.width = Math.max(0, Math.min(100, pct)) + '%';
		}
		if (sendStatusText && typeof detail === 'string') {
			sendStatusText.textContent = detail;
		}
	}

	function syncSendCustomVisibility() {
		if (!sendTargetSel || !sendCustomFields) return;
		sendCustomFields.style.display = (sendTargetSel.value === 'custom') ? 'flex' : 'none';
	}

	function populateSendTargets(list) {
		if (!sendTargetSel) return;
		const prevVal = sendTargetSel.value;
		sendTargetSel.innerHTML = '';
		const items = Array.isArray(list) ? list : [];
		items.forEach(function (t) {
			if (!t || !t.ref) return;
			const opt = document.createElement('option');
			opt.value = t.ref;
			opt.textContent = (t.label || t.ref) + (t.host ? (' (' + t.host + ')') : '');
			sendTargetSel.appendChild(opt);
		});
		const customOpt = document.createElement('option');
		customOpt.value = 'custom';
		customOpt.textContent = '— وارد کردن دستی آدرس و کلید مشترک —';
		sendTargetSel.appendChild(customOpt);

		if (prevVal && sendTargetSel.querySelector('option[value="' + prevVal.replace(/["\\]/g, '') + '"]')) {
			sendTargetSel.value = prevVal;
		} else if (items.length > 0 && items[0].ref) {
			sendTargetSel.value = items[0].ref;
		} else {
			sendTargetSel.value = 'custom';
		}
		syncSendCustomVisibility();
	}

	async function refreshSendTargetsFromServer() {
		try {
			const fd = new FormData();
			fd.append('action', 'sm_get_send_targets');
			fd.append('nonce', SM_Ajax.nonce);
			const res = await postAjax(fd, 0);
			if (res && res.success && res.data && Array.isArray(res.data.targets)) {
				SM_Ajax.send_targets = res.data.targets;
				populateSendTargets(res.data.targets);
			}
		} catch (e) {
			// Keep currently rendered list on transient failure
		}
	}

	function setSendBusy(busy) {
		sendInFlight = !!busy;
		isRunningJob = !!busy;
		if (sendStartBtn) sendStartBtn.disabled = !!busy;
		if (sendPingBtn) sendPingBtn.disabled = !!busy;
		if (sendTargetSel) sendTargetSel.disabled = !!busy;
		if (sendChunkSizeSel) sendChunkSizeSel.disabled = !!busy;
		if (sendCancelBtn) sendCancelBtn.style.display = busy ? 'inline-flex' : 'none';
		if (sendCloseBtn) sendCloseBtn.disabled = !!busy;
		if (sendXBtn) sendXBtn.disabled = !!busy;
	}

	function appendSendDestinationFields(fd) {
		const ref = sendTargetSel ? sendTargetSel.value : 'custom';
		fd.append('target_ref', ref);
		if (ref === 'custom') {
			fd.append('remote_url', sendRemoteUrl ? sendRemoteUrl.value.trim() : '');
			fd.append('shared_secret', sendSecretInput ? sendSecretInput.value.trim() : '');
			if (sendSslVerifyCb && sendSslVerifyCb.checked) fd.append('ssl_verify', '1');
			if (sendAllowLocalCb && sendAllowLocalCb.checked) fd.append('allow_local_sync', '1');
		}
	}

	function openSendBackupModal(ctx) {
		if (!sendModal || !ctx || !ctx.file) return;
		sendContext = ctx;
		sendCancelFlag = false;
		activeSendSessionId = '';
		if (sendFileScope) sendFileScope.textContent = (ctx.scope === 'inbox') ? 'Inbox' : 'Export';
		if (sendFileName) sendFileName.textContent = String(ctx.file);
		if (sendFileSize) {
			sendFileSize.textContent = (ctx.size_mb !== '' && ctx.size_mb !== null && typeof ctx.size_mb !== 'undefined')
				? (String(ctx.size_mb) + ' MB')
				: '';
			sendFileSize.style.display = sendFileSize.textContent ? 'inline-block' : 'none';
		}
		if (sendStatusWrap) sendStatusWrap.style.display = 'none';
		if (sendProgressBar) sendProgressBar.style.width = '0%';
		if (sendStatusText) sendStatusText.textContent = '';
		populateSendTargets(SM_Ajax.send_targets || []);
		sendModal.style.display = 'flex';
		refreshSendTargetsFromServer();
		if (sendTargetSel) sendTargetSel.focus();
	}

	function closeSendBackupModal() {
		if (!sendModal) return;
		if (sendInFlight) {
			if (!window.confirm('ارسال بکاپ هنوز در حال انجام است. آیا می‌خواهید ارسال متوقف و پنجره بسته شود؟')) {
				return;
			}
			sendCancelFlag = true;
			return;
		}
		sendModal.style.display = 'none';
		sendContext = null;
	}

	if (sendTargetSel) {
		sendTargetSel.addEventListener('change', syncSendCustomVisibility);
	}
	if (sendToggleSecretBtn && sendSecretInput) {
		sendToggleSecretBtn.addEventListener('click', function () {
			const show = sendSecretInput.type === 'password';
			sendSecretInput.type = show ? 'text' : 'password';
			sendToggleSecretBtn.textContent = show ? 'مخفی' : 'نمایش';
		});
	}
	if (sendCloseBtn) sendCloseBtn.addEventListener('click', closeSendBackupModal);
	if (sendXBtn) sendXBtn.addEventListener('click', closeSendBackupModal);
	if (sendModal) {
		sendModal.addEventListener('click', function (e) {
			if (e.target === sendModal) closeSendBackupModal();
		});
	}
	document.addEventListener('keydown', function (e) {
		if (e.key === 'Escape' && sendModal && sendModal.style.display === 'flex') {
			closeSendBackupModal();
		}
	});

	if (sendPingBtn) {
		sendPingBtn.addEventListener('click', function () {
			if (sendTargetSel && sendTargetSel.value === 'custom') {
				const rUrl = sendRemoteUrl ? sendRemoteUrl.value.trim() : '';
				const sec = sendSecretInput ? sendSecretInput.value.trim() : '';
				if (!rUrl || sec.length < 24) {
					setSendStatus('error', 'آدرس سایت مقصد و کلید مشترک حداقل ۲۴ کاراکتری را وارد کنید.', 0, '');
					return;
				}
			}
			withButtonBusy(sendPingBtn, 'در حال تست...', async function () {
				try {
					const fd = new FormData();
					fd.append('action', 'sm_ping_send_target');
					fd.append('nonce', SM_Ajax.nonce);
					appendSendDestinationFields(fd);
					const res = await postAjax(fd, 0);
					if (res && res.success) {
						const msg = (res.data && res.data.message ? res.data.message : 'اتصال برقرار شد.')
							+ (res.data && res.data.latency_ms ? (' (' + res.data.latency_ms + ' ms)') : '');
						setSendStatus('success', msg, 0, '');
					} else {
						setSendStatus('error', extractErrorMessage(res, 'تست اتصال با سایت مقصد ناموفق بود.'), 0, '');
					}
				} catch (err) {
					setSendStatus('error', 'خطا در تست اتصال: ' + (err && err.message ? err.message : 'خطای نامشخص'), 0, '');
				}
			});
		});
	}

	if (sendCancelBtn) {
		sendCancelBtn.addEventListener('click', function () {
			sendCancelFlag = true;
			sendCancelBtn.disabled = true;
			setSendStatus('warn', 'در حال لغو ارسال و پاک‌سازی فایل موقت در سایت مقصد...', undefined, 'لطفاً چند لحظه صبر کنید...');
		});
	}

	async function abortSendSession(sessionId) {
		if (!sessionId) return;
		try {
			const fd = new FormData();
			fd.append('action', 'sm_send_backup_step');
			fd.append('nonce', SM_Ajax.nonce);
			fd.append('phase', 'abort');
			fd.append('session_id', sessionId);
			await postAjax(fd, 0);
		} catch (e) {}
	}

	if (sendStartBtn) {
		sendStartBtn.addEventListener('click', async function () {
			if (!sendContext || sendInFlight) return;
			if (sendTargetSel && sendTargetSel.value === 'custom') {
				const rUrl = sendRemoteUrl ? sendRemoteUrl.value.trim() : '';
				const sec = sendSecretInput ? sendSecretInput.value.trim() : '';
				if (!rUrl || sec.length < 24) {
					setSendStatus('error', 'آدرس سایت مقصد و کلید مشترک حداقل ۲۴ کاراکتری الزامی است.', 0, '');
					return;
				}
			}

			sendCancelFlag = false;
			activeSendSessionId = '';
			if (sendCancelBtn) sendCancelBtn.disabled = false;
			setSendBusy(true);
			setSendStatus('warn', 'در حال آماده‌سازی نشست ارسال و محاسبه امضای SHA-256...', 2, '');

			try {
				const initFd = new FormData();
				initFd.append('action', 'sm_send_backup_step');
				initFd.append('nonce', SM_Ajax.nonce);
				initFd.append('phase', 'init');
				initFd.append('scope', sendContext.scope || 'export');
				initFd.append('job', sendContext.job || '');
				initFd.append('file', sendContext.file || '');
				initFd.append('chunk_size', sendChunkSizeSel ? sendChunkSizeSel.value : '524288');
				appendSendDestinationFields(initFd);

				const initRes = await postAjax(initFd, 1);
				if (!initRes || !initRes.success || !initRes.data || !initRes.data.session_id) {
					setSendStatus('error', extractErrorMessage(initRes, 'شروع نشست ارسال در سایت مقصد ناموفق بود.'), 0, '');
					return;
				}

				const initData = initRes.data;
				activeSendSessionId = initData.session_id;
				const totalChunks = Number(initData.total_chunks) || 1;
				const totalBytes = Number(initData.file_size) || 0;
				setSendStatus('warn', 'در حال ارسال قطعات بکاپ به ' + (initData.destination || 'سایت مقصد') + '...', 4, 'قطعه ۰ از ' + totalChunks + ' — ' + formatMb(0) + ' از ' + formatMb(totalBytes));

				for (let idx = 0; idx < totalChunks; idx++) {
					if (sendCancelFlag) {
						await abortSendSession(activeSendSessionId);
						activeSendSessionId = '';
						setSendStatus('warn', 'ارسال بکاپ لغو شد و فایل موقت در سایت مقصد پاک‌سازی گردید.', 0, '');
						return;
					}
					const cFd = new FormData();
					cFd.append('action', 'sm_send_backup_step');
					cFd.append('nonce', SM_Ajax.nonce);
					cFd.append('phase', 'chunk');
					cFd.append('session_id', activeSendSessionId);
					cFd.append('chunk_index', String(idx));

					const cRes = await postAjax(cFd, 2);
					if (!cRes || !cRes.success || !cRes.data) {
						await abortSendSession(activeSendSessionId);
						activeSendSessionId = '';
						setSendStatus('error', extractErrorMessage(cRes, 'خطا در ارسال قطعه ' + (idx + 1) + ' از ' + totalChunks + '.'), 0, '');
						return;
					}
					const pct = Number(cRes.data.progress) || Math.round(((idx + 1) / totalChunks) * 95);
					const sent = Number(cRes.data.bytes_sent) || 0;
					setSendStatus(
						'warn',
						'در حال ارسال قطعات بکاپ به ' + (initData.destination || 'سایت مقصد') + '...',
						pct,
						'قطعه ' + (idx + 1) + ' از ' + totalChunks + ' — ' + formatMb(sent) + ' از ' + formatMb(totalBytes) + ' (' + pct + '%)'
					);
				}

				if (sendCancelFlag) {
					await abortSendSession(activeSendSessionId);
					activeSendSessionId = '';
					setSendStatus('warn', 'ارسال بکاپ لغو شد و فایل موقت در سایت مقصد پاک‌سازی گردید.', 0, '');
					return;
				}

				setSendStatus('warn', 'در حال تأیید نهایی امضای SHA-256 و انتقال به پوشه Inbox سایت مقصد...', 97, 'لطفاً صبر کنید...');
				const finFd = new FormData();
				finFd.append('action', 'sm_send_backup_step');
				finFd.append('nonce', SM_Ajax.nonce);
				finFd.append('phase', 'finalize');
				finFd.append('session_id', activeSendSessionId);

				const finRes = await postAjax(finFd, 1);
				activeSendSessionId = '';
				if (!finRes || !finRes.success || !finRes.data) {
					setSendStatus('error', extractErrorMessage(finRes, 'تأیید نهایی بکاپ در سایت مقصد ناموفق بود.'), 0, '');
					return;
				}

				const finData = finRes.data;
				const doneMsg = finData.message || ('بکاپ «' + (finData.saved_filename || initData.filename) + '» با موفقیت به Inbox سایت مقصد ارسال شد.');
				const detailTxt = 'فایل ذخیره‌شده در مقصد: ' + (finData.saved_filename || initData.filename)
					+ ' | حجم: ' + formatMb(finData.size_bytes || totalBytes)
					+ (typeof finData.duration_sec === 'number' ? (' | مدت: ' + finData.duration_sec + ' ثانیه') : '');
				setSendStatus('success', doneMsg, 100, detailTxt);
				showToast('success', doneMsg);
				if (typeof loadHistory === 'function') loadHistory();
				if (typeof loadSyncLogs === 'function') loadSyncLogs();
			} catch (err) {
				if (activeSendSessionId) {
					await abortSendSession(activeSendSessionId);
					activeSendSessionId = '';
				}
				setSendStatus('error', 'خطا در ارسال بکاپ: ' + (err && err.message ? err.message : 'خطای نامشخص'), 0, '');
			} finally {
				setSendBusy(false);
			}
		});
	}
})();
