const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
const port = 3000;
const hostname = '127.0.0.1';

app.use(express.json());

mongoose.connect('mongodb://127.0.0.1:27017/practica3')
    .then(() => console.log("Database connection successful"))
    .catch((error) => console.log("Error de conexión:", error));

const userSchema = new mongoose.Schema({
    username: { type: String, unique: true },
    password: String,
});

const User = mongoose.model('User', userSchema);


app.post('/register', async (req, res) => {
    const { username, password } = req.body;
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const user = new User({ username, password: hashedPassword });
        await user.save();
        res.status(201).json({ message: 'Usuario registrado con éxito' });
    } catch (error) {
        res.status(500).json({ message: 'Error al registrar usuario' });
    }
});


app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const user = await User.findOne({ username });
    if (!user) {
      return res.status(404).json({ message: 'Usuario no encontrado' });
    }
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(401).json({ message: 'Contraseña incorrecta' });
    }
    const token = jwt.sign({ userId: user._id }, 'secret_key');
    res.json({ token });
  } catch (error) {
    res.status(500).json({ message: 'Error en el servidor' });
  }
});




const verifyToken = (req, res, next) => {
   
    const token = req.headers['authorization'];

    if (!token) {
        
        return res.status(403).json({ message: 'No proporciono token' });
    }

    jwt.verify(token, 'secret_key', (err, decoded) => {
        if (err) {
            return res.status(401).json({ message: 'Token invalido' });
        }
        req.userId = decoded.userId;
        next();
    });
};

// Ruta protegida
app.get('/protected', verifyToken, (req, res) => {
    res.json({ message: 'Acceso concedido a ruta protegida', userId: req.userId });
});

app.listen(port, () => {
    console.log(`Servidor corriendo en http://${hostname}:${port}/`);
});