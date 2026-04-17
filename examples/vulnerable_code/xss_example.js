/**
 * 示例：XSS 和 eval 漏洞代码
 *
 * ⚠️ 警告：此代码仅用于安全审计演示，切勿在生产环境中使用！
 */

// ❌ 不安全：直接使用 innerHTML 插入用户输入
function displayUserInput(input) {
    const container = document.getElementById('output');
    container.innerHTML = input; // XSS 风险：用户可注入恶意脚本
}

// ❌ 不安全：使用 document.write
function showSearchResult(query) {
    document.write('<h1>搜索结果: ' + query + '</h1>'); // XSS 风险
}

// ✅ 安全：使用 textContent
function displayUserInputSafe(input) {
    const container = document.getElementById('output');
    container.textContent = input; // 安全：自动转义 HTML
}

// ❌ 不安全：使用 eval 执行动态代码
function calculateExpression(expr) {
    return eval(expr); // 极其危险：可执行任意代码
}

// ❌ 不安全：使用 new Function
function runDynamicCode(code) {
    const fn = new Function('return ' + code);
    return fn(); // 同 eval，可执行任意代码
}

// ❌ 不安全：setTimeout 传入字符串
function delayedAction(action) {
    setTimeout(action, 1000); // 如果 action 是字符串则会被 eval
}

// ✅ 安全：setTimeout 传入函数
function delayedActionSafe(callback) {
    setTimeout(callback, 1000); // 安全：传入函数引用
}

// ❌ 不安全：CORS 配置允许所有源
const corsOptions = {
    origin: '*', // 允许任何源访问
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    credentials: true,
};

// ❌ 不安全：硬编码 API Key
const apiKey = "YOUR_API_KEY_HERE";
const stripeKey = "sk_test_REDACTED_KEY";
