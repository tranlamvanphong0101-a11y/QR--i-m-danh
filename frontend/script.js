function getSessionId() {
    // Check URL hash first (from QR redirect)
    const hashParams = new URLSearchParams(window.location.hash.substring(1));
    const hashSession = hashParams.get('sessionId');
    
    if (hashSession) return hashSession;
    
    // Fallback to query parameter
    const urlParams = new URLSearchParams(window.location.search);
    return urlParams.get('sessionId');
}

const sessionId = getSessionId();
const ticket = new URLSearchParams(window.location.search).get('ticket') || '';
// "end" = mã điểm danh cuối giờ (xác nhận còn ở lớp)
const phase = new URLSearchParams(window.location.search).get('phase') === 'end' ? 'end' : 'start';
function todayVN() { return new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Ho_Chi_Minh' }); }
function loadLast() {
    try { const v = JSON.parse(localStorage.getItem('att_last') || 'null'); return v && v.date === todayVN() ? v : null; } catch (e) { return null; }
}
function saveLast(name, universityRollNo, school) {
    try { localStorage.setItem('att_last', JSON.stringify({ date: todayVN(), name, universityRollNo, school })); } catch (e) {}
}
// "Cấu hình máy" không phụ thuộc trình duyệt: dùng để phát hiện cùng một điện thoại mở bằng nhiều trình duyệt
function getGpuInfo() {
    try {
        var c = document.createElement('canvas');
        var gl = c.getContext('webgl') || c.getContext('experimental-webgl');
        var ext = gl && gl.getExtension('WEBGL_debug_renderer_info');
        if (ext) return gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) + '|' + gl.getParameter(ext.UNMASKED_RENDERER_WEBGL);
    } catch (e) {}
    return '';
}

// Thông tin thiết bị để máy chủ phát hiện máy tính giả làm điện thoại / giả lập
function getEnvInfo(priv) {
    return {
        platform: String(navigator.platform || ''),
        gpu: getGpuInfo().slice(0, 200),
        touch: typeof navigator.maxTouchPoints === 'number' ? navigator.maxTouchPoints : undefined,
        priv: priv || 'unknown'
    };
}

// Lấy vị trí nhiều lần trong khoảng 3 giây (vị trí thật luôn dao động nhẹ, vị trí giả thường đứng yên tuyệt đối)
function collectLocation() {
    return new Promise(function (resolve, reject) {
        if (!navigator.geolocation) return reject(new Error('nogeo'));
        var samples = [], done = false, endTimer = null, hardTimer = null, watchId = null;
        function finish() {
            if (done) return;
            done = true;
            if (watchId !== null) navigator.geolocation.clearWatch(watchId);
            clearTimeout(endTimer); clearTimeout(hardTimer);
            if (samples.length) resolve(samples); else reject(new Error('timeout'));
        }
        watchId = navigator.geolocation.watchPosition(function (p) {
            samples.push({ lat: p.coords.latitude, lng: p.coords.longitude, acc: p.coords.accuracy });
            if (samples.length === 1) endTimer = setTimeout(finish, 3000);
            if (samples.length >= 5) finish();
        }, function (err) {
            if (!samples.length && !done) {
                done = true;
                if (watchId !== null) navigator.geolocation.clearWatch(watchId);
                clearTimeout(hardTimer);
                reject(err);
            }
        }, { enableHighAccuracy: true, maximumAge: 0, timeout: 15000 });
        hardTimer = setTimeout(finish, 16000);
    });
}

function getDeviceGroup() {
    try {
        var gpu = getGpuInfo();
        var parts = [
            Math.max(screen.width, screen.height) + 'x' + Math.min(screen.width, screen.height),
            window.devicePixelRatio || 1,
            navigator.hardwareConcurrency || 0,
            navigator.maxTouchPoints || 0,
            screen.colorDepth || 0,
            navigator.platform || '',
            Intl.DateTimeFormat().resolvedOptions().timeZone || '',
            gpu
        ].join('|');
        var h = 5381;
        for (var i = 0; i < parts.length; i++) { h = ((h * 33) ^ parts.charCodeAt(i)) >>> 0; }
        return h.toString(16).padStart(8, '0');
    } catch (e) {
        return '';
    }
}

// Mã thiết bị: một mã NGẪU NHIÊN tạo một lần và lưu trong trình duyệt này.
// (Trước đây mã được tính từ cấu hình máy, nên hai bạn dùng cùng đời điện thoại
//  bị trùng mã và bị báo nhầm "Thiết bị này đã dùng để điểm danh hôm nay".)
function randomId() {
    try {
        if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
        var a = new Uint8Array(16);
        crypto.getRandomValues(a);
        return Array.from(a, function (x) { return x.toString(16).padStart(2, '0'); }).join('');
    } catch (e) {
        return String(Date.now()) + Math.random().toString(16).slice(2);
    }
}

async function generateDeviceFingerprint() {
    var KEY = 'att_device_id';
    try {
        var v = localStorage.getItem(KEY);
        if (v && /^[A-Za-z0-9-]{16,64}$/.test(v)) return 'd-' + v;
        v = randomId();
        localStorage.setItem(KEY, v);
        return 'd-' + v;
    } catch (e) {
        // Trình duyệt không cho lưu: dùng mã tạm cho lần này
        return 'd-tmp-' + randomId();
    }
}

document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("attendanceForm");
    const statusElement = document.getElementById("status");
    const submitButton = form.querySelector("button[type='submit']");
    const API_ENDPOINT = "/mark-attendance";
    const SHOW_DASHBOARD = false; // đổi thành true khi muốn cho sinh viên vào dashboard
    let isSubmitting = false;

    // Dashboard button handler
    document.getElementById('view-dashboard-btn').addEventListener('click', function() {
        const rollNo = document.getElementById('rollInput').value.trim();
        if (!rollNo) {
            document.getElementById('accessMessage').textContent = 'Please enter your roll number';
            document.getElementById('accessMessage').className = 'text-sm text-center mt-4 text-red-600';
            return;
        }
        window.location.href = `/dashboard.html?rollNo=${encodeURIComponent(rollNo)}`;
    });

    function setStatus(text, color) {
        statusElement.innerText = text;
        statusElement.className = "text-center mt-4 text-sm " + (color || "text-red-600");
    }
    function resetButton() {
        isSubmitting = false;
        submitButton.disabled = false;
        submitButton.innerHTML = phase === 'end' ? `Xác nhận còn ở lớp` : `Xác nhận có mặt`;
    }

    if (phase === 'end') {
        document.getElementById('pageTitle').textContent = 'Xác nhận còn ở lớp';
        document.getElementById('pageSub').textContent = 'Điểm danh cuối giờ';
        document.getElementById('schoolField').classList.add('hidden');
        document.getElementById('nameField').classList.add('hidden');
        const last = loadLast();
        const who = document.getElementById('endWho');
        if (last) {
            document.getElementById('universityRollNo').value = last.universityRollNo;
            who.textContent = 'Bạn: ' + last.name + ' · ' + last.universityRollNo + ' · ' + last.school;
        } else {
            who.textContent = 'Nhập MSSV bạn đã dùng để điểm danh đầu giờ. Phải dùng đúng điện thoại đã điểm danh đầu giờ.';
        }
        who.classList.remove('hidden');
        resetButton();
    }

    function showSuccess(name, universityRollNo, school) {
        if (phase === 'end') document.getElementById('okTitle').textContent = 'Đã xác nhận còn ở lớp!';
        document.getElementById("okName").textContent = name;
        document.getElementById("okId").textContent = universityRollNo;
        document.getElementById("okSchool").textContent = school;
        document.getElementById("okTime").textContent = new Date().toLocaleTimeString("vi-VN", { hour: "2-digit", minute: "2-digit", timeZone: "Asia/Ho_Chi_Minh" });
        form.classList.add("hidden");
        statusElement.innerText = "";
        var lb = document.getElementById("locBox"); if (lb) lb.classList.add("hidden");
        var lh = document.getElementById("locHint"); if (lh) lh.classList.add("hidden");
        document.getElementById("successScreen").classList.remove("hidden");
        window.scrollTo(0, 0);
        if (navigator.vibrate) { try { navigator.vibrate(200); } catch (e) {} }
    }

    form.addEventListener("submit", async function (event) {
        event.preventDefault();
        if (isSubmitting) return;

        if (!sessionId || !ticket) {
            setStatus("Hãy dùng camera quét trực tiếp mã QR đang chiếu trên màn hình");
            return;
        }

        const name = document.getElementById("name").value.trim();
        const universityRollNo = document.getElementById("universityRollNo").value.replace(/\s+/g, "").toUpperCase();
        // Đọc trường từ nút đang được chọn trên màn hình (không chỉ dựa vào ô ẩn)
        const schoolHidden = document.getElementById("school");
        const pickedSchool = document.querySelector('input[name="schoolPick"]:checked');
        const school = (pickedSchool && pickedSchool.value) || schoolHidden.value;
        if (school) schoolHidden.value = school;

        const missing = [];
        if (phase === 'end') {
            if (!universityRollNo) missing.push({ msg: "missRoll", el: document.getElementById("universityRollNo"), text: "điền mã số sinh viên" });
        } else {
        if (!school) missing.push({ msg: "missSchool", el: document.querySelector(".school-grid"), text: "chọn trường" });
        if (!universityRollNo) missing.push({ msg: "missRoll", el: document.getElementById("universityRollNo"), text: "điền mã số sinh viên" });
        if (!name) missing.push({ msg: "missName", el: document.getElementById("name"), text: "điền họ và tên" });
        }
        if (missing.length) {
            missing.forEach(function (m) {
                if (m.el) m.el.classList.add("miss");
                const p = document.getElementById(m.msg);
                if (p) p.classList.remove("hidden");
            });
            setStatus("Bạn chưa " + missing.map(function (m) { return m.text; }).join(", ") + ". Xem các ô tô đỏ ở trên.");
            const first = missing[0].el;
            if (first) {
                try { first.scrollIntoView({ behavior: "smooth", block: "center" }); } catch (e) { first.scrollIntoView(); }
                if (first.tagName === "INPUT") { try { first.focus({ preventScroll: true }); } catch (e) {} }
            }
            return;
        }

        isSubmitting = true;
        submitButton.disabled = true;
        submitButton.innerHTML = `Đang kiểm tra...`;

        try {
            // Chặn tab ẩn danh / riêng tư
            const priv = window.__privateCheck ? await window.__privateCheck : 'unknown';
            if (priv === 'private') {
                setStatus("Bạn đang mở tab ẩn danh / riêng tư. Hãy mở trình duyệt bình thường rồi quét lại mã.");
                resetButton();
                return;
            }

            const validationResponse = await fetch('/api/validate-session', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ sessionId, ticket })
            });
            const validationData = await validationResponse.json().catch(() => ({}));
            if (!validationData.valid) {
                setStatus(validationData.message || "Mã QR không hợp lệ hoặc đã hết hạn. Hãy quét lại.");
                resetButton();
                return;
            }

            const fingerprint = await generateDeviceFingerprint();

            submitButton.innerHTML = `Đang lấy vị trí...`;
            let samples;
            try {
                samples = await collectLocation();
            } catch (geoErr) {
                setStatus("Không lấy được vị trí. Hãy bật GPS và cho phép vị trí rồi thử lại.");
                resetButton();
                return;
            }
            // Dùng lần đo chính xác nhất
            const best = samples.slice().sort((a, b) => (a.acc || 9999) - (b.acc || 9999))[0];

            submitButton.innerHTML = `Đang gửi...`;
            if (phase === 'end') {
                const r2 = await fetch('/mark-checkout', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        universityRollNo,
                        location: { lat: best.lat, lng: best.lng, acc: best.acc },
                        deviceFingerprint: fingerprint,
                        env: getEnvInfo(priv),
                        sessionId,
                        ticket
                    })
                });
                const d2 = await r2.json().catch(() => ({}));
                if (!r2.ok) throw new Error(d2.message || 'Xác nhận không thành công');
                showSuccess(d2.name || '', d2.universityRollNo || universityRollNo, d2.school || '');
                resetButton();
                return;
            }
            const payload = {
                name,
                universityRollNo,
                school,
                location: { lat: best.lat, lng: best.lng, acc: best.acc },
                samples,
                deviceFingerprint: fingerprint,
                deviceGroup: getDeviceGroup(),
                env: getEnvInfo(priv),
                sessionId,
                ticket
            };

            const response = await fetch(API_ENDPOINT, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload)
            });
            const data = await response.json().catch(() => ({}));

            if (response.status === 400 && (data.message === "Attendance already marked today" || data.message === "Bạn đã điểm danh hôm nay rồi")) {
                setStatus("Bạn đã điểm danh hôm nay rồi", "text-yellow-600");
                if (SHOW_DASHBOARD) window.location.href = `/dashboard.html?rollNo=${encodeURIComponent(universityRollNo)}`;
                resetButton();
                return;
            }
            if (!response.ok) throw new Error(data.message || "Điểm danh không thành công");

            if (SHOW_DASHBOARD) {
                window.location.href = `/dashboard.html?rollNo=${encodeURIComponent(universityRollNo)}`;
            } else {
                saveLast(name, universityRollNo, school);
                showSuccess(name, universityRollNo, school);
            }
            resetButton();
        } catch (err) {
            console.error("Attendance error:", err);
            setStatus(err && err.message ? err.message : "Có lỗi xảy ra, hãy thử lại.");
            resetButton();
        }
    });
});