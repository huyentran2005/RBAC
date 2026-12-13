// Tài khoản ứng dụng chỉ thao tác trên database của bài tập.
const appDb = db.getSiblingDB('it4409_rbac');
if (!appDb.getUser(process.env.MONGO_USERNAME)) appDb.createUser({
  user: process.env.MONGO_USERNAME,
  pwd: process.env.MONGO_PASSWORD,
  roles: [{ role: 'readWrite', db: 'it4409_rbac' }],
});
