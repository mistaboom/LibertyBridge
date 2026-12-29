"use strict";
const byId = id => document.getElementById(id);
byId('go-back')?.addEventListener('click', () => history.back());
byId('search')?.addEventListener('input', event => {
    const needle = event.target.value.trim().toUpperCase();
    document.querySelectorAll('[data-search]').forEach(el => {
        el.hidden = !el.dataset.search.toUpperCase().includes(needle);
    });
});
function bindResult(box, dismiss) {
    const close = box.querySelector('[data-dismiss]');
    close.hidden = false;
    close.addEventListener('click', dismiss);
}

// Keep credentials and consent in the current page when a signature needs fixing.
function signatureError(control, alert, invalid) {
    alert.hidden = !invalid;
    if (invalid) {
        control.setAttribute('aria-invalid', 'true');
        control.setAttribute('aria-describedby', alert.id);
    } else {
        control.removeAttribute('aria-invalid');
        control.removeAttribute('aria-describedby');
    }
}

function setupSignature(input) {
    const form = input.form;
    const error = byId('signature-error');
    const fields = ['first_name', 'middle_name', 'last_name'];
    const normalize = value => value.trim().replace(/\s+/g, ' ');
    function validName() {
        const name = input.dataset.signer ||
            normalize(fields.map(field => form.elements[field].value).join(' '));
        const mismatch = normalize(input.value) !== name;
        if (mismatch) byId('required-name').textContent = name;
        signatureError(input, error, mismatch);
        return !mismatch;
    }
    // Required fields can fail browser validation before the submit event.
    input.addEventListener('invalid', event => {
        event.preventDefault();
        validName();
        if (form.querySelector(':invalid') === input) input.focus();
    });
    form.addEventListener('input', event => {
        if (!error.hidden && ['typed', ...fields].includes(event.target.name)) validName();
    });

    const pad = byId('draw').querySelector('canvas');
    const drawError = byId('draw-error');
    for (const [control, box] of [[input, error], [pad, drawError]]) {
        bindResult(box, () => {
            signatureError(control, box, false);
            control.focus({preventScroll: true});
        });
    }
    const strokes = [];
    const drawing = () => form.elements.method.value === 'drawn';
    function selectMethod() {
        const draw = drawing();
        byId('draw').hidden = !draw;
        input.hidden = draw;
        input.disabled = draw;
        input.required = !draw;
        form.elements.drawn.disabled = !draw;
        if (draw) signatureError(input, error, false);
        else signatureError(pad, drawError, false);
    }
    form.addEventListener('change', event => {
        if (event.target.name === 'method') selectMethod();
    });
    selectMethod();
    form.addEventListener('submit', event => {
        if (drawing()) {
            // As in validate_signature, separate taps alone do not make a line.
            if (strokes.some(stroke => stroke.length > 1)) {
                form.elements.drawn.value = JSON.stringify(strokes);
                return;
            }
            event.preventDefault();
            signatureError(pad, drawError, true);
            pad.focus();
        } else if (!validName()) {
            event.preventDefault();
            input.focus();
        }
    });

    const ink = pad.getContext('2d');
    if (!ink || !window.PointerEvent) return;
    let pen = null, points = 0;
    ink.lineWidth = 4;
    ink.lineCap = 'round';
    ink.strokeStyle = '#12394a';
    byId('draw-option').hidden = false;
    function point(event) {
        const r = pad.getBoundingClientRect();
        if (!r.width || !r.height) return null;
        const unit = v => Math.max(0, Math.min(1, Math.round(v * 10000) / 10000));
        return [unit((event.clientX - r.left) / r.width), unit((event.clientY - r.top) / r.height)];
    }
    pad.addEventListener('pointerdown', event => {
        if (pen !== null || strokes.length >= 128 || points >= 4095) return;
        const p = point(event);
        if (!p) return;
        pad.setPointerCapture(event.pointerId);
        pen = event.pointerId;
        strokes.push([p]);
        points++;
        ink.beginPath();
        ink.moveTo(p[0] * pad.width, p[1] * pad.height);
    });
    pad.addEventListener('pointermove', event => {
        if (event.pointerId !== pen || points >= 4096) return;
        const p = point(event);
        const stroke = strokes.at(-1);
        const last = stroke.at(-1);
        if (!p || (p[0] === last[0] && p[1] === last[1])) return;
        stroke.push(p);
        points++;
        ink.lineTo(p[0] * pad.width, p[1] * pad.height);
        ink.stroke();
        if (!drawError.hidden) signatureError(pad, drawError, false);
    });
    pad.addEventListener('lostpointercapture', event => {
        if (event.pointerId === pen) pen = null;
    });
    byId('clear').addEventListener('click', () => {
        strokes.length = 0;
        points = 0;
        pen = null;
        form.elements.drawn.value = '';
        ink.clearRect(0, 0, pad.width, pad.height);
    });
}
const signature = document.querySelector('input[data-signer]');
if (signature) setupSignature(signature);

const plan=byId('calculator');
if (plan) {
    // Visual estimate only. The server calculates with integer bytes.
    plan.addEventListener('input',()=>{
        const f=new FormData(plan);
        const capacity=Number(f.get('total'))*(f.get('unit')==='TB'?1000:1);
        const reserve=Number(f.get('reserve'))*({'%':capacity/100,'GB':1,'TB':1000}[f.get('reserve_unit')]);
        const users=Number(f.get('users'));
        const amount=Math.floor(((capacity-reserve)*100)/users+1e-9)/100;
        const fmt=n=>Number.isFinite(n)&&amount>0&&Number.isInteger(users)&&users>0&&reserve>=0?
            n.toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2})+' GB':'—';
        byId('per-user').value=fmt(amount);
        byId('reserved').textContent=fmt(reserve);
        byId('allocated').textContent=fmt(amount*users);
        byId('unused').textContent=fmt(capacity-amount*users);
    });
}

// On small screens the section list can fold away. Without JS all links stay visible.
const menu = document.querySelector('.menu-toggle');
if (menu) {
    menu.hidden = false;
    menu.addEventListener('click', () => {
        menu.setAttribute('aria-expanded', String(menu.getAttribute('aria-expanded') !== 'true'));
    });
}
