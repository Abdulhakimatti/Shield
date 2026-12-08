(function () {
  var themeToggle = document.getElementById('themeToggle');
  if (themeToggle) {
    var savedTheme = localStorage.getItem('dg-theme');
    if (savedTheme === 'light') document.body.classList.add('light-mode');
    themeToggle.setAttribute('aria-label', document.body.classList.contains('light-mode') ? 'تفعيل الوضع الداكن' : 'تفعيل الوضع الفاتح');
    themeToggle.querySelector('span').textContent = document.body.classList.contains('light-mode') ? '☾' : '☼';
    themeToggle.addEventListener('click', function () {
      var lightMode = document.body.classList.toggle('light-mode');
      localStorage.setItem('dg-theme', lightMode ? 'light' : 'dark');
      themeToggle.setAttribute('aria-label', lightMode ? 'تفعيل الوضع الداكن' : 'تفعيل الوضع الفاتح');
      themeToggle.querySelector('span').textContent = lightMode ? '☾' : '☼';
    });
  }

  var search = document.getElementById('guideSearch');
  if (search) {
    var cards = Array.prototype.slice.call(document.querySelectorAll('.guide-item'));
    var count = document.getElementById('guideCount');
    var empty = document.getElementById('noGuides');
    search.addEventListener('input', function () {
      var query = search.value.trim().toLocaleLowerCase('ar');
      var visible = 0;
      cards.forEach(function (card) {
        var matches = card.dataset.search.toLocaleLowerCase('ar').indexOf(query) !== -1;
        card.classList.toggle('d-none', !matches);
        visible += matches ? 1 : 0;
      });
      document.querySelectorAll('.guide-category').forEach(function (group) {
        group.classList.toggle('d-none', !group.querySelector('.guide-item:not(.d-none)'));
      });
      count.textContent = visible + ' موضوع';
      empty.classList.toggle('d-none', visible !== 0);
    });
  }

  document.querySelectorAll('.reveal-password').forEach(function (button) {
    button.addEventListener('click', function () {
      var input = document.getElementById('password');
      var reveal = input.type === 'password';
      input.type = reveal ? 'text' : 'password';
      button.setAttribute('aria-label', reveal ? 'إخفاء كلمة المرور' : 'إظهار كلمة المرور');
      button.setAttribute('aria-pressed', reveal ? 'true' : 'false');
    });
  });

  var passwordInput = document.getElementById('password');
  var strengthBar = document.getElementById('passwordStrengthBar');
  var strengthTrack = document.querySelector('.password-strength-track');
  var strengthText = document.getElementById('passwordStrengthText');
  if (passwordInput && strengthBar && strengthTrack && strengthText) {
    var checks = {
      length: function (value) { return value.length >= 12; },
      upper: function (value) { return /[A-Z]/.test(value); },
      lower: function (value) { return /[a-z]/.test(value); },
      number: function (value) { return /[0-9]/.test(value); },
      symbol: function (value) { return /[^A-Za-z0-9]/.test(value); }
    };
    passwordInput.addEventListener('input', function () {
      var value = passwordInput.value;
      var score = 0;
      Object.keys(checks).forEach(function (name) {
        var passed = checks[name](value);
        var item = document.querySelector('[data-rule="' + name + '"]');
        if (item) {
          item.classList.toggle('is-met', passed);
          item.querySelector('span').textContent = passed ? '✓' : '×';
        }
        score += passed ? 1 : 0;
      });
      strengthBar.style.width = (score * 20) + '%';
      strengthTrack.setAttribute('aria-valuenow', String(score));
      var level = score <= 2 ? 'weak' : score === 3 ? 'medium' : score === 4 ? 'good' : 'strong';
      strengthTrack.dataset.strength = value ? level : '';
      strengthText.textContent = !value ? 'ابدأ الكتابة لمعرفة مستوى القوة' : ({weak: 'ضعيفة — أضف مزيدًا من التنوع والطول', medium: 'متوسطة — أكمل المتطلبات لتحسينها', good: 'جيدة — كلمة فريدة أفضل', strong: 'قوية وفق هذه المؤشرات'})[level];
    });
  }

  document.querySelectorAll('[data-password-tab]').forEach(function (tab) {
    tab.addEventListener('click', function () {
      document.querySelectorAll('[data-password-tab]').forEach(function (otherTab) {
        var active = otherTab === tab;
        otherTab.classList.toggle('active', active);
        otherTab.setAttribute('aria-selected', active ? 'true' : 'false');
        var panel = document.getElementById(otherTab.getAttribute('aria-controls'));
        if (panel) panel.hidden = !active;
      });
    });
  });

  var lengthRange = document.getElementById('passwordLength');
  var lengthValue = document.getElementById('passwordLengthValue');
  var generatedOutput = document.getElementById('generatedPassword');
  var generatorStatus = document.getElementById('generatorStatus');
  var generateButton = document.getElementById('generatePassword');
  function secureIndex(max) {
    var bytes = new Uint8Array(1);
    var ceiling = 256 - (256 % max);
    do { window.crypto.getRandomValues(bytes); } while (bytes[0] >= ceiling);
    return bytes[0] % max;
  }
  if (lengthRange && lengthValue) {
    lengthRange.addEventListener('input', function () { lengthValue.textContent = lengthRange.value; });
  }
  if (generateButton && generatedOutput && generatorStatus) {
    generateButton.addEventListener('click', function () {
      if (!window.crypto || !window.crypto.getRandomValues) {
        generatorStatus.textContent = 'المتصفح لا يدعم التوليد الآمن. افتح الموقع عبر HTTPS.';
        return;
      }
      var groups = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789'];
      if (document.getElementById('includeSymbols').checked) groups.push('!@#$%&*+-_=?');
      var alphabet = groups.join('');
      var chars = groups.map(function (group) { return group[secureIndex(group.length)]; });
      while (chars.length < Number(lengthRange.value)) chars.push(alphabet[secureIndex(alphabet.length)]);
      for (var i = chars.length - 1; i > 0; i--) {
        var j = secureIndex(i + 1);
        var temp = chars[i]; chars[i] = chars[j]; chars[j] = temp;
      }
      generatedOutput.value = chars.join('');
      generatorStatus.textContent = 'تم إنشاء كلمة مرور قوية داخل المتصفح.';
    });
  }

  var copyGenerated = document.getElementById('copyGeneratedPassword');
  if (copyGenerated && generatedOutput && generatorStatus) {
    copyGenerated.addEventListener('click', function () {
      if (!generatedOutput.value) {
        generatorStatus.textContent = 'ولّد كلمة المرور أولًا.';
        return;
      }
      function copied() { generatorStatus.textContent = 'نُسخت كلمة المرور. احفظها في مدير كلمات مرور آمن.'; }
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(generatedOutput.value).then(copied).catch(function () {
          generatedOutput.select();
          document.execCommand('copy');
          copied();
        });
      } else {
        generatedOutput.select();
        document.execCommand('copy');
        copied();
      }
    });
  }

  var quiz = document.getElementById('passwordQuizForm');
  if (quiz) {
    quiz.addEventListener('submit', function (event) {
      event.preventDefault();
      var result = document.getElementById('passwordQuizResult');
      var names = ['uniquePasswords', 'longPassword', 'twoFactor'];
      var answers = names.map(function (name) { return quiz.querySelector('input[name="' + name + '"]:checked'); });
      if (answers.some(function (answer) { return !answer; })) {
        result.textContent = 'أجب عن الأسئلة الثلاثة أولًا.';
        return;
      }
      var score = answers.filter(function (answer) { return answer.value === 'yes'; }).length;
      result.textContent = score === 3 ? 'ممتاز! لديك عادات جيدة لحماية حساباتك.' : score === 2 ? 'جيد. طبّق النصيحة المتبقية لتحسين حمايتك.' : 'ابدأ بكلمة مختلفة وطويلة لكل حساب، وفعّل التحقق بخطوتين.';
    });
  }
})();
