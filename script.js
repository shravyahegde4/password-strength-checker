document.addEventListener('DOMContentLoaded', () => {
  // DOM Elements
  const passwordInput = document.getElementById('password-input');
  const toggleVisibilityBtn = document.getElementById('toggle-visibility');
  const eyeIcon = document.getElementById('eye-icon');
  
  const strengthStatus = document.getElementById('strength-status');
  const meterSegments = [
    document.getElementById('segment-1'),
    document.getElementById('segment-2'),
    document.getElementById('segment-3'),
    document.getElementById('segment-4'),
    document.getElementById('segment-5')
  ];

  const warningBox = document.getElementById('warning-box');
  const warningTitle = document.getElementById('warning-title');
  const warningDesc = document.getElementById('warning-desc');

  const ruleLength = document.getElementById('rule-length');
  const ruleUpper = document.getElementById('rule-upper');
  const ruleLower = document.getElementById('rule-lower');
  const ruleNumber = document.getElementById('rule-number');
  const ruleSymbol = document.getElementById('rule-symbol');

  const lenDisplay = document.getElementById('analysis-len');
  const entropyDisplay = document.getElementById('analysis-entropy');

  const crackOnline = document.getElementById('crack-online');
  const crackOffline = document.getElementById('crack-offline');
  const crackSuper = document.getElementById('crack-super');

  // Generator Elements
  const genLength = document.getElementById('gen-length');
  const lengthVal = document.getElementById('length-val');
  const genUpper = document.getElementById('gen-upper');
  const genLower = document.getElementById('gen-lower');
  const genNumbers = document.getElementById('gen-numbers');
  const genSymbols = document.getElementById('gen-symbols');
  const generateBtn = document.getElementById('generate-btn');
  const generatedPasswordDisplay = document.getElementById('generated-password-display');
  const copyBtn = document.getElementById('copy-btn');
  const copyToast = document.getElementById('copy-toast');

  // Character Sets
  const CHARSETS = {
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lower: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()_+-=[]{}|;:\',./<>?'
  };

  // Keyboard pattern sets for security checks
  const SEQUENCES = [
    'qwertyuiop', 'asdfghjkl', 'zxcvbnm',
    '1234567890', '0987654321',
    'abcdefghijklmnopqrstuvwxyz'
  ];

  // 1. Toggle Password Visibility
  let isPasswordVisible = false;
  toggleVisibilityBtn.addEventListener('click', () => {
    isPasswordVisible = !isPasswordVisible;
    passwordInput.type = isPasswordVisible ? 'text' : 'password';
    
    // Toggle SVG icon
    if (isPasswordVisible) {
      eyeIcon.innerHTML = `
        <path stroke-linecap="round" stroke-linejoin="round" d="M3.98 8.223A10.477 10.477 0 001.934 12C3.226 16.338 7.244 19.5 12 19.5c.993 0 1.953-.138 2.863-.395M6.228 6.228A10.45 10.45 0 0112 4.5c4.756 0 8.773 3.162 10.065 7.498a10.523 10.523 0 01-4.293 5.774M6.228 6.228L3 3m3.228 3.228l3.65 3.65m7.822 7.822L21 21m-2.228-2.228l-3.65-3.65m0 0a3 3 0 10-4.243-4.243m4.242 4.242L9.88 9.88" />
      `;
    } else {
      eyeIcon.innerHTML = `
        <path stroke-linecap="round" stroke-linejoin="round" d="M2.036 12.322a1.012 1.012 0 010-.639C3.423 7.51 7.36 4.5 12 4.5c4.638 0 8.573 3.007 9.963 7.178.07.207.07.431 0 .639C20.577 16.49 16.64 19.5 12 19.5c-4.638 0-8.573-3.007-9.963-7.178z"></path>
        <path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"></path>
      `;
    }
  });

  // 2. Slider styling updates dynamically
  function updateSliderBackground(slider) {
    const min = parseFloat(slider.min) || 0;
    const max = parseFloat(slider.max) || 100;
    const val = parseFloat(slider.value) || 0;
    const percentage = ((val - min) / (max - min)) * 100;
    slider.style.backgroundSize = `${percentage}% 100%`;
  }
  
  genLength.addEventListener('input', (e) => {
    lengthVal.textContent = e.target.value;
    updateSliderBackground(e.target);
    generatePassword();
  });
  updateSliderBackground(genLength);

  // Prevent user from unchecking all options in generator
  const genCheckboxes = [genUpper, genLower, genNumbers, genSymbols];
  genCheckboxes.forEach(cb => {
    cb.addEventListener('change', () => {
      const activeCount = genCheckboxes.filter(c => c.checked).length;
      if (activeCount === 0) {
        cb.checked = true; // force keep active
      }
      generatePassword();
    });
  });

  // 3. Security Analysis Logic
  passwordInput.addEventListener('input', () => {
    evaluatePassword(passwordInput.value);
  });

  function evaluatePassword(password) {
    const len = password.length;
    lenDisplay.textContent = `${len} character${len === 1 ? '' : 's'}`;
    
    if (len === 0) {
      resetUI();
      return;
    }

    // A. Verify Checklist Criteria
    const hasUpper = /[A-Z]/.test(password);
    const hasLower = /[a-z]/.test(password);
    const hasNumber = /[0-9]/.test(password);
    const hasSymbol = /[^A-Za-z0-9]/.test(password);
    const hasMinLength = len >= 8;

    updateCriterion(ruleLength, hasMinLength);
    updateCriterion(ruleUpper, hasUpper);
    updateCriterion(ruleLower, hasLower);
    updateCriterion(ruleNumber, hasNumber);
    updateCriterion(ruleSymbol, hasSymbol);

    // B. Calculate Pool Size
    let poolSize = 0;
    if (hasLower) poolSize += CHARSETS.lower.length; // 26
    if (hasUpper) poolSize += CHARSETS.upper.length; // 26
    if (hasNumber) poolSize += CHARSETS.numbers.length; // 10
    if (hasSymbol) poolSize += CHARSETS.symbols.length; // 29

    // C. Calculate Entropy
    let entropy = 0;
    if (poolSize > 0) {
      entropy = Math.round(len * Math.log2(poolSize));
    }
    entropyDisplay.textContent = `${entropy} bits`;

    // D. Scan for Pattern Heuristics
    const heuristics = checkPatternHeuristics(password);
    
    // E. Determine Strength Score (0 to 5)
    let score = 0;
    let statusText = "";
    let statusColorClass = "";

    if (len < 8) {
      score = 1;
      statusText = "Very Weak";
      statusColorClass = "var(--color-weakest)";
    } else if (entropy < 28) {
      score = 1;
      statusText = "Very Weak";
      statusColorClass = "var(--color-weakest)";
    } else if (entropy < 36) {
      score = 2;
      statusText = "Weak";
      statusColorClass = "var(--color-weak)";
    } else if (entropy < 60) {
      score = 3;
      statusText = "Medium";
      statusColorClass = "var(--color-medium)";
    } else if (entropy < 80) {
      score = 4;
      statusText = "Strong";
      statusColorClass = "var(--color-strong)";
    } else {
      score = 5;
      statusText = "Excellent";
      statusColorClass = "var(--color-excellent)";
    }

    // Demote score for severe pattern vulnerabilities
    if (heuristics.severity === 'high' && score > 2) {
      score = 2;
      statusText = "Weak (Pattern Detected)";
      statusColorClass = "var(--color-weak)";
    } else if (heuristics.severity === 'medium' && score > 3) {
      score = 3;
      statusText = "Medium (Pattern Detected)";
      statusColorClass = "var(--color-medium)";
    }

    // F. Update Strength Meter UI
    updateMeterUI(score, statusText, statusColorClass);

    // G. Show Warnings Drawer if any
    updateWarningBox(heuristics, score);

    // H. Calculate Time-to-Crack Estimates
    calculateTimeToCrack(poolSize, len);
  }

  function updateCriterion(element, isMet) {
    if (isMet) {
      element.classList.add('met');
    } else {
      element.classList.remove('met');
    }
  }

  function checkPatternHeuristics(password) {
    const lowerPass = password.toLowerCase();

    // 1. Repeating sequences (e.g. 'aaaa', '1111')
    const repeatRegex = /(.)\1{3,}/;
    if (repeatRegex.test(lowerPass)) {
      return {
        severity: 'high',
        title: 'Repeated Characters',
        desc: 'Avoid repeating the same character 4 or more times in a row.'
      };
    }

    // 2. Sequence check (e.g. '12345', 'abcdef')
    for (const seq of SEQUENCES) {
      for (let i = 0; i <= seq.length - 5; i++) {
        const sub = seq.substring(i, i + 5);
        if (lowerPass.includes(sub)) {
          return {
            severity: 'high',
            title: 'Sequential Pattern Detected',
            desc: `Avoid sequential characters like "${sub}". These are easily guessed.`
          };
        }
      }
    }

    // 3. Length warning
    if (password.length >= 8 && password.length < 12) {
      return {
        severity: 'medium',
        title: 'Moderate Length',
        desc: 'While 8 characters is minimum, 12+ makes passwords exponentially stronger.'
      };
    }

    // All clear
    return { severity: 'none', title: '', desc: '' };
  }

  function updateMeterUI(score, label, color) {
    strengthStatus.textContent = label;
    strengthStatus.style.color = color;

    meterSegments.forEach((segment, index) => {
      if (index < score) {
        segment.classList.add('active');
        segment.style.setProperty('--active-color', color);
        // Create matching drop shadow glow
        segment.style.setProperty('--active-glow', color + '40');
      } else {
        segment.classList.remove('active');
        segment.style.removeProperty('--active-color');
        segment.style.removeProperty('--active-glow');
      }
    });
  }

  function updateWarningBox(heuristics, score) {
    if (heuristics.severity === 'high') {
      warningBox.className = 'warning-box';
      warningTitle.textContent = heuristics.title;
      warningDesc.textContent = heuristics.desc;
      warningBox.style.display = 'flex';
    } else if (heuristics.severity === 'medium') {
      warningBox.className = 'warning-box info';
      warningTitle.textContent = heuristics.title;
      warningDesc.textContent = heuristics.desc;
      warningBox.style.display = 'flex';
    } else if (score === 5) {
      warningBox.className = 'warning-box success';
      warningTitle.textContent = 'Excellent Security!';
      warningDesc.textContent = 'Your password is highly secure, has high entropy, and contains no common patterns.';
      warningBox.style.display = 'flex';
    } else {
      warningBox.style.display = 'none';
    }
  }

  function resetUI() {
    strengthStatus.textContent = "Too Short";
    strengthStatus.style.color = 'var(--text-muted)';
    meterSegments.forEach(segment => {
      segment.classList.remove('active');
    });
    [ruleLength, ruleUpper, ruleLower, ruleNumber, ruleSymbol].forEach(r => {
      r.classList.remove('met');
    });
    lenDisplay.textContent = "0 characters";
    entropyDisplay.textContent = "0 bits";
    warningBox.style.display = 'none';
    crackOnline.textContent = "Instantly";
    crackOffline.textContent = "Instantly";
    crackSuper.textContent = "Instantly";
  }

  // Time formatting utilities
  function formatTime(seconds) {
    if (seconds < 1) return 'Instantly';
    if (seconds < 60) return `${Math.round(seconds)} sec`;
    
    const minutes = seconds / 60;
    if (minutes < 60) return `${Math.round(minutes)} min`;
    
    const hours = minutes / 60;
    if (hours < 24) return `${Math.round(hours)} hours`;
    
    const days = hours / 24;
    if (days < 365) return `${Math.round(days)} days`;
    
    const years = days / 365;
    if (years < 1000) return `${Math.round(years)} years`;
    if (years < 1000000) return `${Math.round(years / 1000)}k years`;
    if (years < 1000000000) return `${Math.round(years / 1000000)}M years`;
    return `${Math.round(years / 1000000000)}B years`;
  }

  function calculateTimeToCrack(poolSize, length) {
    if (poolSize === 0 || length === 0) {
      crackOnline.textContent = "Instantly";
      crackOffline.textContent = "Instantly";
      crackSuper.textContent = "Instantly";
      return;
    }

    // Combinations = PoolSize ^ Length
    // Using BigInt or approximations for extremely large numbers to prevent infinity
    const combinations = Math.pow(poolSize, length);

    // Online Attack: 100 guesses/sec (due to API rate limiters)
    const onlineSec = combinations / 100;
    crackOnline.textContent = formatTime(onlineSec);

    // Offline Fast Attack (GPU cluster): 10^10 guesses/sec
    const offlineSec = combinations / 1e10;
    crackOffline.textContent = formatTime(offlineSec);

    // Supercomputer: 10^15 guesses/sec
    const superSec = combinations / 1e15;
    crackSuper.textContent = formatTime(superSec);
  }

  // 4. Secure Password Generator
  function generatePassword() {
    const length = parseInt(genLength.value);
    let charset = '';
    const activeSets = [];

    if (genUpper.checked) {
      charset += CHARSETS.upper;
      activeSets.push(CHARSETS.upper);
    }
    if (genLower.checked) {
      charset += CHARSETS.lower;
      activeSets.push(CHARSETS.lower);
    }
    if (genNumbers.checked) {
      charset += CHARSETS.numbers;
      activeSets.push(CHARSETS.numbers);
    }
    if (genSymbols.checked) {
      charset += CHARSETS.symbols;
      activeSets.push(CHARSETS.symbols);
    }

    if (activeSets.length === 0) {
      generatedPasswordDisplay.textContent = 'Select an option';
      return;
    }

    // To ensure quality, pick at least one character from each active subset first
    let resultArr = [];
    activeSets.forEach(set => {
      resultArr.push(getRandomChar(set));
    });

    // Fill the rest of the password length
    const remaining = length - resultArr.length;
    for (let i = 0; i < remaining; i++) {
      resultArr.push(getRandomChar(charset));
    }

    // Cryptographic shuffle of array elements to distribute forced set chars
    resultArr = cryptoShuffle(resultArr);

    const generatedPassword = resultArr.join('');
    generatedPasswordDisplay.textContent = generatedPassword;
  }

  function getRandomChar(str) {
    const array = new Uint32Array(1);
    window.crypto.getRandomValues(array);
    const randomIndex = array[0] % str.length;
    return str[randomIndex];
  }

  // Fisher-Yates shuffle using CSPRNG
  function cryptoShuffle(array) {
    const arr = [...array];
    const len = arr.length;
    const randomVals = new Uint32Array(len);
    window.crypto.getRandomValues(randomVals);

    for (let i = len - 1; i > 0; i--) {
      const j = randomVals[i] % (i + 1);
      const temp = arr[i];
      arr[i] = arr[j];
      arr[j] = temp;
    }
    return arr;
  }

  generateBtn.addEventListener('click', () => {
    // Spin animation on button click
    const svg = generateBtn.querySelector('svg');
    if (svg) {
      svg.style.transition = 'transform 0.5s ease';
      svg.style.transform = 'rotate(360deg)';
      setTimeout(() => {
        svg.style.transform = 'none';
        svg.style.transition = 'none';
      }, 500);
    }
    generatePassword();
  });

  // 5. Copy to Clipboard
  copyBtn.addEventListener('click', () => {
    const passText = generatedPasswordDisplay.textContent;
    if (passText === 'Click Generate' || passText === 'Select an option') return;

    navigator.clipboard.writeText(passText)
      .then(() => {
        showToast();
      })
      .catch(err => {
        console.error('Could not copy text: ', err);
      });
  });

  function showToast() {
    copyToast.classList.add('show');
    setTimeout(() => {
      copyToast.classList.remove('show');
    }, 2500);
  }

  // Initialize values
  generatePassword();
  resetUI();
});
