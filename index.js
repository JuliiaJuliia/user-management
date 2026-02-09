// index.js
import express from 'express';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';

const app = express();
app.use(express.json()); // для парсингу JSON в запросах

// Секретный ключ для JWT
const JWT_SECRET = 'your_secret_key';

// "База даных" в образе масива
let users = [
    { id: 1, username: 'admin', email: 'admin@example.com', password: await bcrypt.hash('admin123', 10), role: 'admin' },
    { id: 2, username: 'user', email: 'user@example.com', password: await bcrypt.hash('user123', 10), role: 'user' }
];

// Middleware для проверки JWT
function authenticateJWT(req, res, next) {
    const authHeader = req.headers.authorization;
    if (authHeader) {
        const token = authHeader.split(' ')[1];
        jwt.verify(token, JWT_SECRET, (err, user) => {
            if (err) {
                return res.status(403).json({ message: 'Недействителен токен' });
            }
            req.user = user;
            next();
        });
    } else {
        res.status(401).json({ message: 'Токен отсутствует' });
    }
}

// Middleware для проверки роли
function authorizeRole(role) {
    return (req, res, next) => {
        if (req.user.role !== role) {
            return res.status(403).json({ message: 'Доступ запрещен' });
        }
        next();
    }
}

// Маршрут логина (для получения токена)
app.post('/login', async (req, res) => {
    const { email, password } = req.body;
    const user = users.find(u => u.email === email);
    if (!user) return res.status(400).json({ message: 'Пользователь не найден' });

    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) return res.status(400).json({ message: 'Неверный пароль' });

    const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, { expiresIn: '1h' });
    res.json({ token });
});

// Слушатель сервера
app.listen(3000, () => console.log('Сервер запущен на порту 3000'));

// Обновленние email
app.put('/update-email', authenticateJWT, (req, res) => {
    const { newEmail } = req.body;
    const user = users.find(u => u.id === req.user.id);
    if (!user) return res.status(404).json({ message: 'Пользователь не найден' });

    // Проверка уникальности email
    if (users.some(u => u.email === newEmail)) {
        return res.status(400).json({ message: 'Email уже используется' });
    }

    user.email = newEmail;
    res.json({ message: 'Email обновлен', user });
});

// Удаление акаунта
app.delete('/delete-account', authenticateJWT, (req, res) => {
    const userIndex = users.findIndex(u => u.id === req.user.id);
    if (userIndex === -1) return res.status(404).json({ message: 'Пользователь не найден' });

    users.splice(userIndex, 1);
    res.json({ message: 'Акаунт удалено' });
});

// Обновлдение роли пользователя (только для admin)
app.put('/update-role', authenticateJWT, authorizeRole('admin'), (req, res) => {
    const { id, newRole } = req.body;
    const user = users.find(u => u.id === id);
    if (!user) return res.status(404).json({ message: 'Пользоваьтель не найден' });

    user.role = newRole;
    res.json({ message: 'Роль оновлено', user });
});

// Оновлення токена
app.post('/refresh-token', authenticateJWT, (req, res) => {
    const user = users.find(u => u.id === req.user.id);
    if (!user) return res.status(404).json({ message: 'Користувач не знайдений' });

    const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, { expiresIn: '1h' });
    res.json({ token });
});


