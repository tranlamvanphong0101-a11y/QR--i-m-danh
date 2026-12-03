const mongoose = require("mongoose");

// Trò ấp trứng khủng long trên trang giáo viên: mỗi buổi điểm danh xong được ấp thêm một buổi.
const dinoSchema = new mongoose.Schema({
  key: { type: String, default: "main", unique: true },
  species: { type: String, default: "" },      // loài đang ấp / đang nuôi
  points: { type: Number, default: 0 },        // số buổi đã ấp: 0-2 trứng, 3-5 mới nở, 6-8 đang lớn, 9 tốt nghiệp
  name: { type: String, default: "" },         // tên cô đặt khi trứng nở
  order: { type: [String], default: [] },      // thứ tự các loài sẽ ấp
  done: { type: [{ species: String, name: String, doneAt: String }], default: [] }, // các bé đã "tốt nghiệp"
  lastWarmAt: { type: Date, default: null }
});

module.exports = mongoose.model("Dino", dinoSchema);
