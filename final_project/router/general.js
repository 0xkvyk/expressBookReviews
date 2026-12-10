const express = require('express');
const axios = require('axios');
const crypto = require('crypto');

const books = require('./booksdb.js');
const { isValid, users } = require('./auth_users.js');
const { PORT } = require('../config.js');

const public_users = express.Router();

// Check whether an ISBN exists in the original book database.
const bookExists = (isbn) => {
  return Object.prototype.hasOwnProperty.call(books, isbn);
};

// Normalize text for case-insensitive searches.
const normalize = (value) => {
  return String(value).trim().toLowerCase();
};

// Register a new customer.
public_users.post('/register', (req, res, next) => {
  const { username, password } = req.body || {};

  if (
    typeof username !== 'string' ||
    typeof password !== 'string' ||
    !username.trim() ||
    !password.trim()
  ) {
    return res.status(400).json({
      message: 'Username and password are required.'
    });
  }

  const cleanUsername = username.trim();

  if (!/^[a-zA-Z0-9_-]{3,50}$/.test(cleanUsername)) {
    return res.status(400).json({
      message: 'Username must contain 3 to 50 letters, numbers, underscores or hyphens.'
    });
  }

  if (password.length < 8 || password.length > 128) {
    return res.status(400).json({
      message: 'Password must contain 8 to 128 characters.'
    });
  }

  if (isValid(cleanUsername)) {
    return res.status(409).json({
      message: 'Username already exists.'
    });
  }

  // Generate a random salt and hash the password asynchronously.
  const salt = crypto.randomBytes(16).toString('hex');

  crypto.scrypt(password, salt, 64, (error, derivedKey) => {
    if (error) {
      return next(error);
    }

    // Recheck username after the asynchronous operation.
    if (isValid(cleanUsername)) {
      return res.status(409).json({
        message: 'Username already exists.'
      });
    }

    users.push({
      username: cleanUsername,
      salt,
      passwordHash: derivedKey.toString('hex')
    });

    return res.status(201).json({
      message: 'Customer successfully registered.',
      username: cleanUsername
    });
  });
});

// Task 1: Get all books.
public_users.get('/', (req, res) => {
  return res.status(200)
    .type('application/json')
    .send(JSON.stringify(books, null, 2));
});

// Task 2: Get book details by ISBN.
public_users.get('/isbn/:isbn', (req, res) => {
  const isbn = req.params.isbn;

  if (!bookExists(isbn)) {
    return res.status(404).json({
      message: 'Book not found for the specified ISBN.'
    });
  }

  return res.status(200).json(books[isbn]);
});

// Task 3: Get all books by author.
public_users.get('/author/:author', (req, res) => {
  const author = normalize(req.params.author);

  const matchingBooks = Object.fromEntries(
    Object.entries(books).filter(([isbn, book]) => {
      return normalize(book.author) === author;
    })
  );

  if (Object.keys(matchingBooks).length === 0) {
    return res.status(404).json({
      message: 'No books found for the specified author.'
    });
  }

  return res.status(200).json(matchingBooks);
});

// Task 4: Get books by title.
public_users.get('/title/:title', (req, res) => {
  const title = normalize(req.params.title);

  const matchingBooks = Object.fromEntries(
    Object.entries(books).filter(([isbn, book]) => {
      return normalize(book.title) === title;
    })
  );

  if (Object.keys(matchingBooks).length === 0) {
    return res.status(404).json({
      message: 'No books found for the specified title.'
    });
  }

  return res.status(200).json(matchingBooks);
});

// Task 5: Get book reviews by ISBN.
public_users.get('/review/:isbn', (req, res) => {
  const isbn = req.params.isbn;

  if (!bookExists(isbn)) {
    return res.status(404).json({
      message: 'Book not found.'
    });
  }

  const reviews = books[isbn].reviews;

  if (Object.keys(reviews).length === 0) {
    return res.status(200).json({
      message: 'No reviews found for this book.'
    });
  }

  return res.status(200).json(reviews);
});

// Axios configuration for asynchronous API requests.
const apiClient = axios.create({
  baseURL: `http://127.0.0.1:${PORT}`,
  timeout: 5000,
  proxy: false
});

// Task 10: Retrieve all books using Axios and async/await.
async function getAllBooks() {
  const response = await apiClient.get('/');
  return response.data;
}

// Task 11: Retrieve book by ISBN using Axios and async/await.
async function getBookByISBN(isbn) {
  const response = await apiClient.get(
    `/isbn/${encodeURIComponent(isbn)}`
  );

  return response.data;
}

// Task 12: Retrieve books by author using Axios and async/await.
async function getBooksByAuthor(author) {
  const response = await apiClient.get(
    `/author/${encodeURIComponent(author)}`
  );

  return response.data;
}

// Task 13: Retrieve books by title using Axios and async/await.
async function getBooksByTitle(title) {
  const response = await apiClient.get(
    `/title/${encodeURIComponent(title)}`
  );

  return response.data;
}

// Export the public router and asynchronous methods.
module.exports.general = public_users;
module.exports.getAllBooks = getAllBooks;
module.exports.getBookByISBN = getBookByISBN;
module.exports.getBooksByAuthor = getBooksByAuthor;
module.exports.getBooksByTitle = getBooksByTitle;
