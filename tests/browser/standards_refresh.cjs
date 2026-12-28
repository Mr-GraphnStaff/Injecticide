/* Candidate UI acceptance; executed only through the managed working launcher. */
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

assert.ok(process.env.AGENT_WORKING_DIR, 'Use the managed working launcher.');
const http = require('node:http');
const {execFileSync} = require('node:child_process');
const root = process.cwd(), run = process.env.AGENT_WORKING_DIR;
const output = path.join(run, 'reports', 'browser', 'standards-refresh');
fs.mkdirSync(output, {recursive:true});
const cache = path.join(root, 'working', 'cache', 'browser');
const assets = path.join(cache, 'scan-resource-regression');
const {chromium} = require(path.join(cache, 'node_modules', 'playwright'));
const source = fs.readFileSync(path.join(root, 'webapp/static/components/PackageEditor.jsx'), 'utf8') + '\n' + fs.readFileSync(path.join(root, 'webapp/static/app.js'), 'utf8');
const template = fs.readFileSync(path.join(root, 'webapp/static/org-policy-template.json'), 'utf8');
const python = `import base64,io,json,zipfile
files={
'plugin.json':{'$schema':'https://agent-plugins.org/schemas/1.1.0/plugin.schema.json','name':'standards-demo','version':'1.0.0','description':'Synthetic acceptance'},
'skills/demo/SKILL.md':'---\\nname: demo\\ndescription: Explain inputs.\\n---\\nExplain supplied inputs.',
'ui.json':{'_meta':{'ui':{'permissions':{'camera':{},'microphone':{}},'csp':{'connectDomains':['https://api.example.test']}},'openai/ui':{'permissions':{'localNetwork':{}}}}},
'demo.html':'<html><body>Synthetic document</body></html>'}
b=io.BytesIO()
with zipfile.ZipFile(b,'w') as z:
 for p,v in files.items():z.writestr(p,v if isinstance(v,str) else json.dumps(v))
print(base64.b64encode(b.getvalue()).decode())`;
const fixture = Buffer.from(execFileSync('python', ['-c', python], {cwd:root,encoding:'utf8'}).trim(), 'base64');
const errors = [];
const deadline = setTimeout(()=>{console.error('Standards browser check exceeded 120 seconds.');process.exit(1);},120000);
const server = http.createServer(async(req,res)=>{
    if(req.url === '/') {res.setHeader('Content-Type','text/html;charset=utf-8');return res.end('<html lang="en"><head><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/static/home.css"></head><body><div id="root"></div><script src="/react.js"></script><script src="/react-dom.js"></script><script src="/babel.js"></script><script src="/fixture.js"></script></body></html>');}
    if(['/react.js','/react-dom.js','/babel.js'].includes(req.url)) return res.end(fs.readFileSync(path.join(assets,req.url.slice(1))));
    if(req.url === '/fixture.js') return res.end('eval(Babel.transform('+JSON.stringify(source.replace('ReactDOM.render(<Root />,','ReactDOM.render(<App />,'))+',{presets:["react"]}).code)');
    if(req.url === '/static/home.css') {res.setHeader('Content-Type','text/css');return res.end(fs.readFileSync(path.join(root,'webapp/static/home.css')));}
    if(req.url === '/static/org-policy-template.json') return res.end(template);
    if(req.url === '/static/finding-labels.json') return res.end(fs.readFileSync(path.join(root,'webapp/static/finding-labels.json')));
    if(req.url.startsWith('/api/skills/')) {
        const chunks=[];for await(const chunk of req)chunks.push(chunk);
        try {const upstream=await fetch((process.env.INJECTICIDE_TEST_URL||'http://127.0.0.1:8247')+req.url,{method:req.method,headers:req.headers['content-type']?{'Content-Type':req.headers['content-type']}:{},...(req.method==='POST'?{body:Buffer.concat(chunks)}:{})});res.writeHead(upstream.status,{'Content-Type':'application/json'});return res.end(await upstream.text());}
        catch(error){res.writeHead(502);return res.end('{}');}
    }
    res.setHeader('Content-Type','application/json');res.end('[]');
});
(async()=>{
    await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
    const browser=await chromium.launch({headless:true,channel:'msedge',downloadsPath:path.join(output,'downloads')});
    try {
        const page=await browser.newPage({acceptDownloads:true});page.setDefaultTimeout(30000);
        page.on('pageerror',error=>errors.push(error.message));
        await page.goto(`http://127.0.0.1:${server.address().port}`);
        for(const value of ['codex','chatgpt','claude-api','claude-cowork']) assert.equal(await page.locator(`select option[value="${value}"]`).count() > 0,true);
        await page.getByLabel('Skill file',{exact:true}).setInputFiles({name:'standards.plugin',mimeType:'application/zip',buffer:fixture});
        await page.getByRole('button',{name:'Scan Skill File/Bundle',exact:true}).click();
        await page.locator('[data-assurance-assessment]').waitFor({state:'attached'});
        await page.getByRole('tab',{name:'Standards',exact:true}).click();
        const assessment=page.locator('[data-assurance-assessment]');
        const extension=page.locator('[data-extension-security]');
        assert.match(await assessment.innerText(),/not a compliance certificate/);
        assert.match(await extension.innerText(),/camera/);
        assert.match(await extension.innerText(),/localNetwork/);
        await assessment.getByRole('navigation',{name:'Standards evidence pages'}).getByRole('button',{name:'Next',exact:true}).click();
        await assessment.getByText('Framework versions and publication status',{exact:true}).click();
        assert.match(await assessment.innerText(),/1\.1\.0|2026/);
        await page.getByRole('button',{name:'detailed',exact:true}).click();
        const download=page.waitForEvent('download');await page.getByRole('button',{name:'Export Detailed',exact:true}).click();
        const markdown=fs.readFileSync(await(await download).path(),'utf8');
        assert.match(markdown,/## Standards evidence review/);assert.match(markdown,/## Extensions, permissions and remote content/);
        const full=page.waitForEvent('download');await page.getByRole('button',{name:'Download full data (JSON)',exact:true}).click();
        const report=JSON.parse(fs.readFileSync(await(await full).path(),'utf8')).result;
        assert.ok(report.assurance_assessment.controls.length > 10);assert.ok(report.extension_security.permission_names.includes('localNetwork'));
        const bomDownload=page.waitForEvent('download');await page.getByRole('button',{name:'Export file inventory (CycloneDX)',exact:true}).click();
        const bom=JSON.parse(fs.readFileSync(await(await bomDownload).path(),'utf8'));
        assert.equal(bom.bomFormat,'CycloneDX');assert.equal(bom.specVersion,'1.7');assert.ok(bom.components.length >= 4);
        await page.setViewportSize({width:390,height:844});await extension.scrollIntoViewIfNeeded();
        assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
        const scroll=extension.getByRole('region',{name:'Extension evidence table; scroll horizontally for additional columns'});
        await scroll.focus();await page.keyboard.press('ArrowRight');
        await page.waitForFunction(()=>document.querySelector('[data-extension-security] .standards-table-scroll').scrollLeft > 0);
        await scroll.evaluate(node=>node.scrollLeft=0);
        const colors=await scroll.evaluate(node=>({text:getComputedStyle(node.querySelector('td')).color,background:getComputedStyle(node).backgroundColor}));
        const luminance=value=>{const rgb=value.match(/[\d.]+/g).slice(0,3).map(Number).map(v=>{v/=255;return v<=.04045?v/12.92:Math.pow((v+.055)/1.055,2.4);});return .2126*rgb[0]+.7152*rgb[1]+.0722*rgb[2];};
        const light=luminance(colors.text),dark=luminance(colors.background);
        assert.ok((Math.max(light,dark)+.05)/(Math.min(light,dark)+.05)>=4.5,'Evidence text needs WCAG AA contrast');
        await page.screenshot({path:path.join(output,'standards-mobile.png')});
        const capture={schema:'injecticide-mcp-skill-capture/v1',server_id:'synthetic',skills:[{uri:'skill://demo/SKILL.md',frontmatter:{name:'demo',description:'Review.'},resources:[{uri:'skill://demo/SKILL.md',size:4,digest:'sha256:'+'0'.repeat(64)}]}],captured_resources:[{uri:'skill://demo/SKILL.md',text:'fake'}]};
        await page.getByLabel('Skill file',{exact:true}).setInputFiles({name:'tampered-capture.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(capture))});
        await page.getByRole('button',{name:'Scan Skill File/Bundle',exact:true}).click();
        await page.waitForFunction(()=>document.querySelector('[data-extension-security]')?.textContent.includes('capture_resource_integrity_mismatch'));
        await page.getByRole('tab',{name:'Standards',exact:true}).click();
        assert.match(await extension.innerText(),/Captured remote skill/);assert.match(await extension.innerText(),/invalid/);
        await extension.scrollIntoViewIfNeeded();
        await page.screenshot({path:path.join(output,'tampered-capture-mobile.png')});
        assert.deepEqual(errors,[]);
        const result={result:'passed',controls:report.assurance_assessment.controls.length,checks:['real API scan','product profiles','extension permissions','assurance pagination','Markdown export','JSON export','390px layout'],errors};
        fs.writeFileSync(path.join(output,'result.json'),JSON.stringify(result,null,2));console.log(JSON.stringify({...result,output}));
    } finally {await browser.close();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));clearTimeout(deadline);}
})().catch(error=>{console.error(error);server.closeAllConnections();server.close();clearTimeout(deadline);process.exitCode=1;});
