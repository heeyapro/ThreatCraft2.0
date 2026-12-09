'use strict';

(() => {
  const stencilTypes = {
    external_entity: 'StencilRectangle',
    process: 'StencilEllipse',
    data_store: 'StencilParallelLines',
  };
  const assetTypes = {
    external_entity: 'External Entity',
    process: 'Process',
    data_store: 'Data Store',
  };
  const emptyMessage = 'Generate a DFD or open an existing DFD JSON file.';
  let openedFromDomain = null;
  let graph = null;
  let tm7 = '';
  let previewVersion = 0;
  let busy = false;
  let applying = false;
  let previewModel = null, previewSvg = null, base = null, camera = null, drag = null, fitMode = 'fit';
  const canvas = $('builderCanvas');
  const diagramCard = $('builderDiagramCard');

  function updateCamera() {
    dfdSetCamera(previewSvg, camera, base, $('builderZoomLevel'));
  }
  function fitPreview(mode = 'fit') {
    if (!previewModel || !previewSvg) return;
    const next = dfdFitBox(canvas, previewModel, previewSvg, mode);
    if (!next) return;
    fitMode = mode;
    base = next;
    camera = {...base};
    updateCamera();
  }
  function zoomPreview(factor, point) {
    if (!camera) return;
    camera = dfdZoomBox(camera, base, factor, point);
    updateCamera();
  }
  function setViewControls(enabled) {
    for (const button of qsa('[data-builder-zoom]')) button.disabled = !enabled;
    $('builderExpand').disabled = !enabled;
    if (!enabled) $('builderZoomLevel').textContent = '100%';
  }
  function worldPoint(event) {
    const point = previewSvg.createSVGPoint();
    point.x = event.clientX; point.y = event.clientY;
    return point.matrixTransform(previewSvg.getScreenCTM().inverse());
  }
  for (const button of qsa('[data-builder-zoom]')) {
    button.addEventListener('click', () => {
      const op = button.dataset.builderZoom;
      if (op === 'fit' || op === 'width') fitPreview(op);
      else zoomPreview(op === 'in' ? 1/1.2 : 1.2);
    });
  }
  $('builderExpand').addEventListener('click', async () => {
    if (document.fullscreenElement === diagramCard) {
      await document.exitFullscreen();
    } else if (diagramCard.classList.contains('expanded')) {
      diagramCard.classList.remove('expanded');
    } else {
      try { await diagramCard.requestFullscreen(); }
      catch { diagramCard.classList.add('expanded'); }
    }
    $('builderExpand').textContent = document.fullscreenElement === diagramCard || diagramCard.classList.contains('expanded') ? 'Exit full screen' : 'Full screen';
    requestAnimationFrame(() => fitPreview());
  });
  document.addEventListener('fullscreenchange', () => {
    $('builderExpand').textContent = document.fullscreenElement === diagramCard ? 'Exit full screen' : 'Full screen';
    if (state.current === 'dfdBuilder') requestAnimationFrame(() => fitPreview());
  });
  if (typeof ResizeObserver !== 'undefined') new ResizeObserver(() => {
    if (state.current === 'dfdBuilder') fitPreview(fitMode);
  }).observe(canvas);
  else window.addEventListener('resize', () => {
    if (state.current === 'dfdBuilder') fitPreview(fitMode);
  });

  function setStatus(message, error = false) {
    const status = $('builderStatus');
    status.textContent = message;
    status.dataset.error = String(error);
  }

  function request(action, body) {
    return api('/api/dfd-builder/' + action, body);
  }

  function clearPreview(message) {
    previewVersion++;
    previewModel = previewSvg = base = camera = drag = null;
    fitMode = 'fit';
    setViewControls(false);
    tm7 = '';
    $('builderApply').disabled = true;
    $('builderDetails').hidden = true;
    $('builderCount').textContent = 'No DFD loaded';
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = message;
    $('builderCanvas').replaceChildren(empty);
  }

  function setGraph(result) {
    if (!result || !Array.isArray(result.nodes) || !Array.isArray(result.data_flows)) {
      throw Error('Choose a DFD JSON file.');
    }
    graph = result;
    $('builderJson').disabled = false;
    const options = $('builderCandidates');
    options.replaceChildren();
    const candidates = Array.isArray(result.candidate_trust_boundaries)
      ? result.candidate_trust_boundaries : [];
    for (const zone of candidates) {
      if (typeof zone?.id !== 'string' || typeof zone.name !== 'string') continue;
      const label = document.createElement('label');
      const input = document.createElement('input');
      input.type = 'checkbox';
      input.value = zone.id.trim();
      input.addEventListener('change', refreshPreview);
      const text = document.createElement('span');
      const name = document.createElement('strong');
      name.textContent = zone.name;
      text.append(name);
      if (typeof zone.reason === 'string' && zone.reason.trim()) {
        const reason = document.createElement('small');
        reason.textContent = zone.reason;
        text.append(reason);
      }
      label.append(input, text);
      options.append(label);
    }
    $('builderCandidatePicker').hidden = !options.childElementCount;
  }

  function clearGraph() {
    graph = null;
    $('builderJson').disabled = true;
    $('builderCandidates').replaceChildren();
    $('builderCandidatePicker').hidden = true;
    clearPreview(emptyMessage);
    setStatus('');
  }

  async function refreshPreview() {
    clearPreview('Preparing the diagram…');
    const version = previewVersion;
    const selected = qsa('input:checked', $('builderCandidates')).map(input => input.value);
    try {
      const data = await request('preview', {graph, selected});
      if (version !== previewVersion) return;
      renderModel(data.model);
      tm7 = data.tm7;
      $('builderApply').disabled = busy || applying;
      setStatus('');
    } catch (error) {
      if (version !== previewVersion) return;
      clearPreview('Check the DFD and the selected trust boundaries.');
      setStatus(error.message, true);
    }
  }

  function renderModel({nodes, flows, boundaries}) {
    // Use the same diagram SVG and semantic shapes as a TM7 imported into Settings.
    const model = {
      nodes: nodes.map(node => ({...node, guid: node.id, stencil_type: stencilTypes[node.type]})),
      flows: flows.map(flow => ({source_guid: flow.source, target_guid: flow.target, label: flow.name})),
      boundaries,
    };
    const host = $('builderCanvas');
    const marker = 'builderDfdArrow';
    host.innerHTML = dfdSvg(marker, 'Data flow diagram preview');
    const svg = qs('svg', host);
    previewModel = model;
    previewSvg = svg;
    renderDFDScene(svg, model, {marker});
    setViewControls(true);
    fitPreview();
    svg.addEventListener('pointerdown', event => {
      if (event.button !== 0 || !camera) return;
      event.preventDefault();
      drag = {id:event.pointerId, x:event.clientX, y:event.clientY, camera:{...camera}};
      svg.setPointerCapture(event.pointerId);
      svg.classList.add('dragging');
    });
    svg.addEventListener('pointermove', event => {
      if (!drag || drag.id !== event.pointerId) return;
      const scale = drag.camera.w / svg.clientWidth;
      camera = {...drag.camera, x:drag.camera.x-(event.clientX-drag.x)*scale, y:drag.camera.y-(event.clientY-drag.y)*scale};
      updateCamera();
    });
    const endDrag = event => {
      if (drag?.id !== event.pointerId) return;
      drag = null;
      svg.classList.remove('dragging');
      if (svg.hasPointerCapture(event.pointerId)) svg.releasePointerCapture(event.pointerId);
    };
    for (const type of ['pointerup','pointercancel','lostpointercapture']) svg.addEventListener(type, endDrag);
    svg.addEventListener('wheel', event => {
      if (!camera) return;
      event.preventDefault();
      zoomPreview(event.deltaY > 0 ? 1.12 : 1/1.12, worldPoint(event));
    }, {passive:false});

    const nodeIndex = new Map(nodes.map(node => [node.id, node]));
    const details = $('builderModelDetails');
    details.replaceChildren();
    for (const [label, entries] of [
      ['Assets', nodes.map(node => `${node.name} · ${assetTypes[node.type]}`)],
      ['Data Flows', flows.map(flow => `${nodeIndex.get(flow.source).name} → ${nodeIndex.get(flow.target).name} · ${flow.name}`)],
      ['Trust Boundaries', boundaries.map(zone => `${zone.name} · ${zone.members.map(id => nodeIndex.get(id).name).join(', ')}`)],
    ]) {
      if (!entries.length) continue;
      const title = document.createElement('h3');
      title.textContent = label;
      const list = document.createElement('ul');
      for (const entry of entries) {
        const item = document.createElement('li');
        item.textContent = entry;
        list.append(item);
      }
      details.append(title, list);
    }
    $('builderDetails').hidden = false;
    const counts = [[nodes.length, 'asset'], [flows.length, 'data flow'], [boundaries.length, 'trust boundary']];
    $('builderCount').textContent = counts.map(([n, name]) => {
      const plural = name === 'trust boundary' ? 'trust boundaries' : name + 's';
      return `${n} ${n === 1 ? name : plural}`;
    }).join(' · ');
  }

  function syncControls() {
    const locked = busy || applying;
    for (const id of ['builderDomain', 'builderRun', 'builderState', 'builderUseCase',
      'builderKey', 'browseBuilderState', 'browseBuilderUseCase',
      'builderCandidatePicker']) $(id).disabled = locked;
    $('builderApply').disabled = locked || !tm7;
    $('builderBack').disabled = applying;
  }

  function bindFile(id, buttonId, onSelect) {
    const input = $(id);
    const name = $(id + 'Name');
    const prompt = name.textContent;
    $(buttonId).addEventListener('click', () => input.click());
    input.addEventListener('change', () => {
      const file = input.files[0];
      name.textContent = file?.name || prompt;
      name.title = name.textContent;
      if (file && onSelect) onSelect(file);
    });
  }

  $('openDfdBuilder').addEventListener('click', () => {
    if (state.busy || hasCompletedResults()) return;
    if (openedFromDomain !== state.domain) {
      $('builderDomain').value = state.domain;
      if (openedFromDomain !== null) {
        $('builderDomain').dispatchEvent(new Event('change'));
      }
      openedFromDomain = state.domain;
    }
    page('dfdBuilder');
    requestAnimationFrame(() => fitPreview(fitMode));
    $('builderTitle').focus({preventScroll:true});
  });
  $('builderBack').addEventListener('click', () => {
    diagramCard.classList.remove('expanded');
    page('setup');
    $('openDfdBuilder').focus();
  });
  $('builderDomain').addEventListener('change', clearGraph);
  bindFile('builderState', 'browseBuilderState');
  bindFile('builderUseCase', 'browseBuilderUseCase');


  $('builderGenerate').addEventListener('submit', async event => {
    event.preventDefault();
    if (busy || applying) return;
    const smd = $('builderState').files[0];
    const useCase = $('builderUseCase').files[0];
    if (!smd || !useCase) {
      setStatus('Select a state machine file and a Use Case TXT file.', true);
      return;
    }
    const progress = $('builderProgress');
    const domain = $('builderDomain').value;
    const key = $('builderKey').value;
    busy = true;
    syncControls();
    progress.value = 0;
    progress.hidden = false;
    setStatus('Starting DFD generation…');
    try {
      const {id} = await request('generate', {
        state: await smd.text(),
        state_name: smd.name,
        use_case: await useCase.text(),
        domain,
        key,
      });
      while (true) {
        const job = await request('job/' + id);
        progress.value = job.percent;
        if (job.status === 'failed') throw Error(job.message);
        if (job.status === 'done') {
          if ($('builderDomain').value === domain) {
            setGraph(job.graph);
            await refreshPreview();
          } else {
            setStatus('');
          }
          break;
        }
        setStatus(job.message);
        await new Promise(resolve => setTimeout(resolve, 800));
      }
    } catch (error) {
      setStatus(error.message, true);
    } finally {
      progress.hidden = true;
      busy = false;
      syncControls();
    }
  });

  $('builderJson').addEventListener('click', () => {
    if (!graph) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(graph, null, 2)], {type:'application/json'}));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'dfd.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  $('builderApply').addEventListener('click', async () => {
    if (busy || applying || !tm7) return;
    applying = true;
    syncControls();
    const name = String(graph.name || 'generated_dfd').replace(/[<>:"/\\|?*\u0000-\u001f]/g, '_').slice(0, 100);
    const file = new File([tm7], name + '.tm7', {type:'application/xml'});
    const inputDomain = $('builderDomain').value;
    try {
      if (document.fullscreenElement === diagramCard) await document.exitFullscreen();
      diagramCard.classList.remove('expanded');
      if (await loadInput(file, {inputDomain, showSetup:true})) {
        openedFromDomain = inputDomain;
        $('fileName').scrollIntoView({block:'nearest'});
      }
    } finally {
      applying = false;
      syncControls();
    }
  });
})();
