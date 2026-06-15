# Walkthrough - Password Strength Checker & Generator

We have successfully built **ShieldCrypt**, a premium, client-side Password Strength Checker and Secure Random Generator using HTML5, Vanilla CSS, and JavaScript.

## Codebase Architecture
The application is entirely self-contained within the directory [password-strength-checker](file:///c:/Users/Hegde/Downloads/Projects/password-strength-checker):
- [index.html](file:///c:/Users/Hegde/Downloads/Projects/password-strength-checker/index.html): Semantic layout container holding the checker input, strength meter segments, entropy readouts, time-to-crack cards, customizable generator options, and security tips cards.
- [style.css](file:///c:/Users/Hegde/Downloads/Projects/password-strength-checker/style.css): Custom fonts, dark neon design system, glassmorphism panel styles, and micro-animations.
- [script.js](file:///c:/Users/Hegde/Downloads/Projects/password-strength-checker/script.js): Assessment heuristics (keyboard paths, repeated sequences), complexity entropy calculations ($E = L \times \log_2(R)$), time-to-crack evaluations, and cryptographically secure random password generation utilizing `window.crypto.getRandomValues()`.

---

## User Interface States & Screenshots

We ran automated browser verification using a subagent to validate user interaction flows. The screenshots below capture the visual interface in action:

````carousel
![1. Initial Page Load Layout](/C:/Users/Hegde/.gemini/antigravity-ide/brain/c1288cbb-7004-404e-88b9-4216377ecd81/initial_page_load_1781549816835.png)
<!-- slide -->
![2. Customizable Password Generator Widget](/C:/Users/Hegde/.gemini/antigravity-ide/brain/c1288cbb-7004-404e-88b9-4216377ecd81/scrolled_generator_1781549826233.png)
<!-- slide -->
![3. Warning alert on detecting a weak sequence ('12345')](/C:/Users/Hegde/.gemini/antigravity-ide/brain/c1288cbb-7004-404e-88b9-4216377ecd81/warning_sequential_1781549878687.png)
<!-- slide -->
![4. Green status badge indicating 'Excellent' strength for high-entropy strings](/C:/Users/Hegde/.gemini/antigravity-ide/brain/c1288cbb-7004-404e-88b9-4216377ecd81/excellent_password_1781549902020.png)
````

### Browser Execution Recording
A full video showing the subagent running these tests is recorded here:
![Interactive Browser Verification Recording](/C:/Users/Hegde/.gemini/antigravity-ide/brain/c1288cbb-7004-404e-88b9-4216377ecd81/verify_password_checker_1781549759797.webp)

---

## Technical Details

### 1. Entropy Calculation
Entropy is computed using:
$$E = L \times \log_2(R)$$
Where:
- $L$ is the password length.
- $R$ is the dynamic range pool size (26 lowercase + 26 uppercase + 10 digits + 29 symbols = up to 91 characters).

### 2. Time-to-Crack Estimator
Calculates combinations ($R^L$) and formats seconds into readable time frames:
- **Online Attack Speed**: 100 attempts/second.
- **Offline Fast GPU Speed**: $10^{10}$ attempts/second.
- **Supercomputer Speed**: $10^{15}$ attempts/second.

### 3. Cryptographically Secure Generator
- Employs `window.crypto.getRandomValues()` for selection.
- Enforces checklist requirements by selecting at least one random character from each active character subgroup, filling remaining length, and running a Fisher-Yates shuffle using cryptographically secure indices.
