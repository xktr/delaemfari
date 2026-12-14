/* ============================================================
   ДЕЛАЕМ ФАРЫ — скрипты сайта
   ============================================================ */
(function () {
  'use strict';

  var C = window.SITE_CONFIG || {};

  // Правки из админ-панели (localStorage) имеют приоритет над config.js
  try {
    var saved = JSON.parse(localStorage.getItem('df_config') || 'null');
    if (saved) {
      (function merge(a, b) {
        for (var k in b) {
          if (b[k] && typeof b[k] === 'object' && !Array.isArray(b[k]) && a[k] && typeof a[k] === 'object' && !Array.isArray(a[k])) {
            merge(a[k], b[k]);
          } else {
            a[k] = b[k];
          }
        }
      })(C, saved);
    }
  } catch (e) { /* ignore */ }

  /* ---------- Подстановка данных из config.js ---------- */
  function fmtPrice(v) {
    return String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ' ') + ' ₽';
  }

  function bindConfig() {
    document.querySelectorAll('[data-bind]').forEach(function (el) {
      var path = el.getAttribute('data-bind').split('.');
      var val = C;
      for (var i = 0; i < path.length; i++) {
        if (val == null) { val = ''; break; }
        val = val[path[i]];
      }
      if (val == null) return;
      if (el.hasAttribute('data-price')) val = fmtPrice(val);
      if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT') {
        el.value = val;
      } else {
        el.textContent = val;
      }
    });

    document.querySelectorAll('[data-bind-href]').forEach(function (el) {
      var path = el.getAttribute('data-bind-href').split('.');
      var val = C;
      for (var i = 0; i < path.length; i++) {
        if (val == null) { val = ''; break; }
        val = val[path[i]];
      }
      if (val) el.setAttribute('href', val);
    });

    // Телефоны в шапке/футере: первый номер
    document.querySelectorAll('[data-phone-link]').forEach(function (el) {
      if (C.phones && C.phones[0]) {
        el.setAttribute('href', 'tel:' + C.phones[0].tel);
        if (el.hasAttribute('data-phone-text')) el.textContent = C.phones[0].display;
      }
    });

    // Список телефонов (контакты)
    document.querySelectorAll('[data-phones-list]').forEach(function (ul) {
      if (!C.phones) return;
      ul.innerHTML = '';
      C.phones.forEach(function (p) {
        var li = document.createElement('li');
        li.className = 'contact-row';
        li.innerHTML =
          '<div class="ico"><svg viewBox="0 0 24 24"><path d="M22 16.9v3a2 2 0 0 1-2.2 2 19.8 19.8 0 0 1-8.6-3.1 19.5 19.5 0 0 1-6-6A19.8 19.8 0 0 1 2.1 4.2 2 2 0 0 1 4.1 2h3a2 2 0 0 1 2 1.7c.1 1 .4 1.9.7 2.8a2 2 0 0 1-.5 2.1L8.1 9.9a16 16 0 0 0 6 6l1.3-1.2a2 2 0 0 1 2.1-.5c.9.3 1.8.6 2.8.7a2 2 0 0 1 1.7 2z"/></svg></div>' +
          '<div><div class="lab">Телефон</div>' +
          '<a class="val" href="tel:' + p.tel + '">' + p.display + '</a></div>';
        ul.appendChild(li);
      });
    });
  }

  /* ---------- Мобильное меню ---------- */
  function initBurger() {
    var burger = document.querySelector('.burger');
    var nav = document.querySelector('.nav');
    if (!burger || !nav) return;
    burger.addEventListener('click', function () {
      burger.classList.toggle('open');
      nav.classList.toggle('open');
      document.body.classList.toggle('menu-open', nav.classList.contains('open'));
    });
    nav.querySelectorAll('a').forEach(function (a) {
      a.addEventListener('click', function () {
        burger.classList.remove('open');
        nav.classList.remove('open');
        document.body.classList.remove('menu-open');
      });
    });
  }

  /* ---------- Появление блоков при скролле ---------- */
  function initReveal() {
    var els = document.querySelectorAll('.reveal');
    if (!('IntersectionObserver' in window) || !els.length) {
      els.forEach(function (e) { e.classList.add('in'); });
      return;
    }
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting) {
          en.target.classList.add('in');
          io.unobserve(en.target);
        }
      });
    }, { threshold: 0.05, rootMargin: '0px 0px 12% 0px' });
    els.forEach(function (e) { io.observe(e); });
    /* страховка: если наблюдатель не сработал — показываем ближние блоки */
    window.addEventListener('load', function () {
      setTimeout(function () {
        document.querySelectorAll('.reveal:not(.in)').forEach(function (e) {
          var r = e.getBoundingClientRect();
          if (r.top < window.innerHeight * 1.3) e.classList.add('in');
        });
      }, 1200);
    });
  }

  /* ---------- Слайдер «До / После» + выбор режима ---------- */
  function initSliders() {
    document.querySelectorAll('.ba').forEach(function (ba) {
      var range = ba.querySelector('.ba-range');
      var line = ba.querySelector('.ba-line');
      var before = ba.querySelector('.ba-before');
      if (!range || !line || !before) return;

      function setClip(v) {
        before.style.clipPath = 'inset(0 ' + (100 - v) + '% 0 0)';
        line.style.left = v + '%';
      }

      function setMode(mode) {
        ba.setAttribute('data-mode', mode);
        if (mode === 'before') {
          before.style.clipPath = 'inset(0 0 0 0)';
          line.style.display = 'none';
          range.disabled = true;
        } else if (mode === 'after') {
          before.style.clipPath = 'inset(0 100% 0 0)';
          line.style.display = 'none';
          range.disabled = true;
        } else {
          line.style.display = '';
          range.disabled = false;
          setClip(parseFloat(range.value));
        }
      }

      range.addEventListener('input', function () {
        if (ba.getAttribute('data-mode') !== 'split') {
          setMode('split');
          ba.querySelectorAll('[data-ba-mode]').forEach(function (b) {
            b.classList.toggle('active', b.getAttribute('data-ba-mode') === 'split');
          });
        }
        setClip(parseFloat(range.value));
      });

      var btns = ba.querySelectorAll('[data-ba-mode]');
      btns.forEach(function (btn) {
        btn.addEventListener('click', function (e) {
          e.preventDefault();
          btns.forEach(function (b) { b.classList.remove('active'); });
          btn.classList.add('active');
          setMode(btn.getAttribute('data-ba-mode'));
        });
      });

      setMode('split');
    });
  }

  /* ---------- Калькулятор стоимости ---------- */
  function initCalc() {
    var box = document.querySelector('[data-calc]');
    if (!box) return;
    var carSel = box.querySelector('[name="calc-car"]');
    var probSel = box.querySelector('[name="calc-problem"]');
    var out = box.querySelector('[data-calc-price]');
    var note = box.querySelector('[data-calc-note]');
    var link = box.querySelector('[data-calc-link]');
    var prices = C.prices || {};

    // коэффициенты по классу авто
    var koef = { 'sedan': 1, 'crossover': 1.12, 'suv': 1.18, 'premium': 1.35 };
    // проблема -> ключ цены
    var map = {
      'bi-led': 'bi_led',
      'stekla': 'stekla',
      'zapotevanie': 'zapotevanie',
      'polirovka': 'polirovka',
      'bronirovanie': 'bronirovanie',
      'regulirovka': 'regulirovka'
    };

    function calc() {
      var k = koef[carSel.value] || 1;
      var key = map[probSel.value];
      var base = parseFloat((prices[key] || '0').toString().replace(/\s/g, ''));
      if (!base) {
        out.textContent = 'уточним по телефону';
        note.textContent = 'Выберите марку и проблему — посчитаем примерную стоимость.';
        return;
      }
      var sum = Math.round(base * k / 500) * 500;
      out.textContent = 'от ' + fmtPrice(sum);
      note.textContent = 'Точную цену назовём после осмотра. В неё уже входит работа и проверка света на стене.';
      if (link && C.max) link.setAttribute('href', C.max);
    }
    carSel.addEventListener('change', calc);
    probSel.addEventListener('change', calc);
    calc();
  }

  /* ---------- Фильтры портфолио ---------- */
  function initFilters() {
    var grid = document.querySelector('[data-works]');
    if (!grid) return;
    var btns = document.querySelectorAll('.filter-btn');
    btns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        btns.forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active');
        var f = btn.getAttribute('data-filter');
        grid.querySelectorAll('.work').forEach(function (card) {
          var ok = f === 'all' ||
            card.getAttribute('data-brand') === f ||
            card.getAttribute('data-type') === f;
          card.style.display = ok ? '' : 'none';
        });
      });
    });
  }

  /* ---------- Формы (заявка -> МАХ) ---------- */
  function initForms() {
    document.querySelectorAll('[data-form]').forEach(function (form) {
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        var name = (form.querySelector('[name="name"]') || {}).value || '';
        var phone = (form.querySelector('[name="phone"]') || {}).value || '';
        var car = (form.querySelector('[name="car"]') || {}).value || '';
        var msg = (form.querySelector('[name="msg"]') || {}).value || '';
        var channel = (form.querySelector('[name="channel"]') || {}).value || '';
        var carSel = form.querySelector('[name="calc-car"]');
        var probSel = form.querySelector('[name="calc-problem"]');
        if (!car && carSel) car = carSel.options[carSel.selectedIndex].text;
        var prob = probSel ? probSel.options[probSel.selectedIndex].text : '';
        var text = 'Заявка с сайта. Имя: ' + name + '; телефон: ' + phone +
          (car ? '; авто: ' + car : '') + (prob ? '; услуга: ' + prob : '') +
          (channel ? '; связь: ' + channel : '') +
          (msg ? '; комментарий: ' + msg : '');
        var ok = form.querySelector('.form-ok');
        if (ok) ok.classList.add('show');
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text);
        } catch (e) {}
        if (C.max) {
          window.open(C.max, '_blank', 'noopener');
        }
        form.reset();
      });
    });
  }

  /* ---------- JSON-LD из конфига (актуальные телефоны/адрес) ---------- */
  function refreshJsonLd() {
    var el = document.getElementById('ld-org');
    if (!el || !C.address) return;
    try {
      var data = JSON.parse(el.textContent);
      if (C.phones && C.phones.length) {
        data.telephone = C.phones.map(function (p) { return p.tel; });
      }
      if (data.address) {
        data.address.streetAddress = C.address.street;
        data.address.addressLocality = C.address.city;
      }
      if (C.map && C.map.lat && data.geo) {
        data.geo.latitude = parseFloat(C.map.lat);
        data.geo.longitude = parseFloat(C.map.lon);
      }
      el.textContent = JSON.stringify(data);
    } catch (err) { /* не критично */ }
  }

  /* ---------- Светящиеся карточки: подсветка следует за курсором ---------- */
  function initGlowCards() {
    if (!window.matchMedia || !window.matchMedia('(hover: hover)').matches) return;
    var cards = document.querySelectorAll(
      '.svc-card, .feat, .review, .work, .brand-card, .hero-panel, .contact-card, .rate-card, .award'
    );
    cards.forEach(function (el) {
      el.classList.add('glow');
      var pending = false;
      el.addEventListener('mousemove', function (e) {
        if (pending) return;
        pending = true;
        requestAnimationFrame(function () {
          var r = el.getBoundingClientRect();
          el.style.setProperty('--mx', (e.clientX - r.left) + 'px');
          el.style.setProperty('--my', (e.clientY - r.top) + 'px');
          pending = false;
        });
      });
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    bindConfig();
    // Живые правки из панели управления (когда подключён бэкенд /api)
    if (window.fetch) {
      fetch('api/public-config').then(function (r) {
        return r.ok ? r.json() : null;
      }).then(function (live) {
        if (!live || typeof live !== 'object') return;
        (function merge(a, b) {
          for (var k in b) {
            if (b[k] && typeof b[k] === 'object' && !Array.isArray(b[k]) && a[k] && typeof a[k] === 'object' && !Array.isArray(a[k])) {
              merge(a[k], b[k]);
            } else {
              a[k] = b[k];
            }
          }
        })(C, live);
        bindConfig();
        refreshJsonLd();
      }).catch(function () { /* статический хостинг — используем config.js */ });
    }
    initBurger();
    initReveal();
    initSliders();
    initCalc();
    initFilters();
    initForms();
    refreshJsonLd();
    initGlowCards();
  });
})();
