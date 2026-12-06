const mongoose = require("mongoose")

const permissionSchema = new mongoose.Schema({
    code: {type: String, require: true, unique:true,  trim: true }, //user:read
    resource: {type: String, require: true, trim: true}, //users
    action: {type: String, require: true, trim: true}, //read
    description: {type: String, default: ""}
})

module.exports = mongoose.model("Permission", permissionSchema)