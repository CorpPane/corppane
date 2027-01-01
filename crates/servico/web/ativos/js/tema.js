(function (o, d, k, p, v, n) {
  d = o.documentElement.dataset;
  d.tema = matchMedia('(prefers-color-scheme:dark)').matches ? 'escuro' : 'claro';
  try {
    d.tema = localStorage.getItem('portal.tema') || d.tema;
    ({ paleta: d.paleta, matiz: d.matiz, cantos: d.cantos, texto: d.texto, v, nav: n } = JSON.parse(localStorage.getItem('portal.aparencia')));
    if (n == 'lateral') d.nav = n;
  } catch {}
  for (p of ['config', v == 2 && /^(?!(grade|oldschool|undefined)$)[a-z]+$/.test(d.paleta) && 'paleta-' + d.paleta])
    if (p) {
      k = o.createElement('link');
      k.blocking = 'render';
      k.rel = 'stylesheet';
      k.href = o.currentScript.src + '/../../css/lazy/' + p + '.css';
      o.head.append(k);
    }
})(document);
