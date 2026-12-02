"""Escaped, self-contained interactive SVG graph. No scripts or data leave it."""
from __future__ import annotations

import html
import json
import hashlib

MAX_NODES = 240


def graph_data(snapshot: dict, max_nodes: int = MAX_NODES, query: str = '') -> dict:
    nodes, edges, values = [], [], {}
    for entity in snapshot.get('entities', []):
        key = 'entity:' + entity['id']
        nodes.append({'id': key, 'kind': 'entity', 'label': entity['value'], 'detail': entity})
        values.setdefault(entity['value'], []).append(key)
    for finding in snapshot.get('findings', []):
        # A finding can mention a value before an analyst creates a typed
        # entity. Represent that exact textual mention without classifying it.
        for value in dict.fromkeys(finding.get('entity_values', [])):
            if value not in values:
                entity_id = 'mention:' + hashlib.sha256(value.encode()).hexdigest()
                values[value] = [entity_id]
                nodes.append({'id': entity_id, 'kind': 'entity', 'label': value, 'detail': {'value': value, 'type': 'Mentioned value; not classified', 'source': 'Exact text in finding.entity_values', 'confidence': 'unknown', 'validation': 'unverified'}})
        key = 'finding:' + finding['id']
        nodes.append({'id': key, 'kind': 'finding', 'label': finding['title'], 'detail': finding})
        for value in dict.fromkeys(finding.get('entity_values', [])):
            for entity_id in values.get(value, []):
                edges.append({'source': key, 'target': entity_id, 'label': 'menciona / mentions', 'kind': 'mention', 'detail': {'relation': 'Exact entity value in finding; no attribution', 'finding_id': finding['id'], 'source': finding.get('source', ''), 'confidence': finding.get('confidence', 'unknown'), 'validation': finding.get('validation', 'unverified')}})
    for link in snapshot.get('links', []):
        edges.append({'source': 'entity:' + link['source_id'], 'target': 'entity:' + link['target_id'], 'label': link['relation'], 'kind': 'analyst', 'detail': {**link, 'source': 'Analyst annotation', 'confidence': 'Not assessed; this is a relationship annotation, not attribution'}})
    needle = query.strip().casefold()
    if needle:
        matched = {node['id'] for node in nodes if needle in json.dumps(node['detail'], ensure_ascii=False).casefold()}
        neighbors = {endpoint for edge in edges if edge['source'] in matched or edge['target'] in matched for endpoint in (edge['source'], edge['target'])}
        nodes = [node for node in nodes if node['id'] in matched | neighbors]
    total = len(nodes)
    nodes = nodes[:max_nodes]
    shown = {node['id'] for node in nodes}
    return {'nodes': nodes, 'edges': [edge for edge in edges if edge['source'] in shown and edge['target'] in shown], 'total': total, 'limited': total > len(nodes)}


def render_graph(snapshot: dict, language: str = 'es', query: str = '') -> str:
    data = graph_data(snapshot, query=query)
    # JSON is a script data element: HTML escaping would break JSON; escape the
    # HTML parser's delimiters so even </script> never terminates this element.
    payload = json.dumps(data, ensure_ascii=False, allow_nan=False).replace('&', '\\u0026').replace('<', '\\u003c').replace('>', '\\u003e').replace('\u2028', '\\u2028').replace('\u2029', '\\u2029')
    es = language == 'es'
    heading = 'Grafo de evidencia' if es else 'Evidence graph'
    help_text = ('Selecciona un nodo o vínculo para leer su fuente, confianza y evidencia. Arrastra nodos; usa la rueda para ampliar. Azul: entidad; naranja: hallazgo. Línea sólida: anotación; discontinua: mención exacta. Las conexiones no demuestran atribución.' if es else 'Select a node or link to read its source, confidence and evidence. Drag nodes; scroll to zoom. Blue: entity; orange: finding. Solid: analyst annotation; dashed: exact mention. Connections do not establish attribution.')
    count = f"{len(data['nodes'])} / {data['total']} " + ('nodos. Filtra el expediente si faltan nodos.' if data['limited'] and es else 'nodes. Filter the case if nodes are missing.' if data['limited'] else 'nodos.' if es else 'nodes.')
    template = '''<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; base-uri 'none'; form-action 'none'"><style>
body{margin:0;font:14px/1.45 system-ui;color:#162737;background:#f7f9fc}header{padding:10px 14px}h3{margin:0}p{margin:6px 0}.layout{display:grid;grid-template-columns: minmax(0, 3fr) minmax(230px,2fr);height:490px;border:1px solid #cbd5e1;border-radius:10px;overflow:hidden}svg{width:100%;height:100%;background:#eef3f8;touch-action:none}aside{padding:12px;overflow:auto;background:white;border-left:1px solid #cbd5e1}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.5 ui-monospace,monospace}.node{cursor:grab;user-select:none}.node:focus circle,.selected circle{stroke:#131d2b;stroke-width:4}.edge{cursor:pointer;stroke:#718096;stroke-width:2}.edge:hover,.edge:focus,.edge.selected{stroke:#c0392b;stroke-width:4}.mention{stroke-dasharray:6 5}text{font-size:10px;fill:#162737;pointer-events:auto}button,input{font:inherit;padding:5px;border:1px solid #94a3b8;border-radius:5px}input{max-width:180px}.dim{opacity:.13}@media(max-width:600px){.layout{grid-template-columns:1fr;height:660px;grid-template-rows:400px 260px}aside{border-left:0;border-top:1px solid #cbd5e1}}
</style></head><body><header><h3>__HEADING__</h3><p>__HELP__</p><p>__COUNT__</p><input id="filter" aria-label="Filter nodes" placeholder="Filtrar / Filter"><button id="reset">Restablecer / Reset</button></header><div class="layout"><svg role="group" aria-label="Evidence graph" viewBox="0 0 760 490"><g id="scene"></g></svg><aside><strong id="title">Selecciona / Select</strong><pre id="detail"></pre></aside></div><script type="application/json" id="graph-data">__DATA__</script><script>
const data=JSON.parse(document.getElementById('graph-data').textContent),svg=document.querySelector('svg'),scene=document.getElementById('scene'),NS='http://www.w3.org/2000/svg',positions=new Map(),nodeElements=new Map(),edgeElements=[];
function make(tag,attributes){const el=document.createElementNS(NS,tag);for(const [k,v] of Object.entries(attributes))el.setAttribute(k,v);return el;}
let scale=1,tx=0,ty=0;function transform(){scene.setAttribute('transform',`translate(${tx} ${ty}) scale(${scale})`)}
function show(item,element){document.querySelectorAll('.selected').forEach(el=>el.classList.remove('selected'));element.classList.add('selected');document.getElementById('title').textContent=item.label;document.getElementById('detail').textContent=JSON.stringify(item.detail,null,2);}
data.nodes.forEach((node,i)=>{const angle=i*2.399963, radius=45+Math.sqrt((i+.5)/Math.max(1,data.nodes.length))*155;positions.set(node.id,{x:380+Math.cos(angle)*radius,y:245+Math.sin(angle)*radius});});
data.edges.forEach(edge=>{const el=make('line',{class:'edge '+edge.kind,tabindex:'0',role:'button','aria-label':edge.label}),title=make('title',{});title.textContent=edge.label;el.append(title);el.addEventListener('click',()=>show(edge,el));el.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();show(edge,el)}});scene.append(el);edgeElements.push([el,edge]);});
function redraw(){for(const [el,edge] of edgeElements){const a=positions.get(edge.source),b=positions.get(edge.target);el.setAttribute('x1',a.x);el.setAttribute('y1',a.y);el.setAttribute('x2',b.x);el.setAttribute('y2',b.y);}for(const [id,el] of nodeElements){const p=positions.get(id);el.setAttribute('transform',`translate(${p.x},${p.y})`)}}
data.nodes.forEach(node=>{const el=make('g',{class:'node',tabindex:'0','role':'button','aria-label':node.label}),circle=make('circle',{r:node.kind==='entity'?10:8,fill:node.kind==='entity'?'#3081c0':'#e69a36',stroke:'white','stroke-width':2}),title=make('title',{}),text=make('text',{x:13,y:4});title.textContent=node.label+' · '+(node.detail.source||node.detail.type||'')+' · '+(node.detail.confidence||'');text.textContent=node.label.length>30?node.label.slice(0,29)+'…':node.label;el.append(circle,title,text);el.addEventListener('click',()=>show(node,el));el.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();show(node,el)}});let dragging=false;el.addEventListener('pointerdown',e=>{dragging=true;el.setPointerCapture(e.pointerId);e.stopPropagation()});el.addEventListener('pointermove',e=>{if(!dragging)return;const p=svg.createSVGPoint();p.x=e.clientX;p.y=e.clientY;const local=p.matrixTransform(scene.getScreenCTM().inverse());positions.set(node.id,{x:local.x,y:local.y});redraw()});el.addEventListener('pointerup',()=>dragging=false);el.addEventListener('pointercancel',()=>dragging=false);nodeElements.set(node.id,el);scene.append(el)});redraw();
svg.addEventListener('wheel',e=>{e.preventDefault();scale=Math.max(.35,Math.min(3,scale*(e.deltaY<0?1.12:.9)));transform()},{passive:false});let pan=null;svg.addEventListener('pointerdown',e=>{if(e.target===svg){pan={x:e.clientX,y:e.clientY,tx,ty};svg.setPointerCapture(e.pointerId)}});svg.addEventListener('pointermove',e=>{if(pan){const rect=svg.getBoundingClientRect();tx=pan.tx+(e.clientX-pan.x)*760/rect.width;ty=pan.ty+(e.clientY-pan.y)*490/rect.height;transform()}});svg.addEventListener('pointerup',()=>pan=null);svg.addEventListener('pointercancel',()=>pan=null);
document.getElementById('reset').addEventListener('click',()=>{scale=1;tx=ty=0;transform();document.getElementById('filter').value='';nodeElements.forEach(el=>el.classList.remove('dim'));edgeElements.forEach(([el])=>el.classList.remove('dim'))});document.getElementById('filter').addEventListener('input',e=>{const q=e.target.value.toLocaleLowerCase(),visible=new Set(data.nodes.filter(n=>JSON.stringify(n.detail).toLocaleLowerCase().includes(q)).map(n=>n.id));nodeElements.forEach((el,id)=>el.classList.toggle('dim',!visible.has(id)));edgeElements.forEach(([el,edge])=>el.classList.toggle('dim',!visible.has(edge.source)&&!visible.has(edge.target)))})
</script></body></html>'''
    return template.replace('__HEADING__', html.escape(heading)).replace('__HELP__', html.escape(help_text)).replace('__COUNT__', html.escape(count)).replace('__DATA__', payload)
